# Copyright: (c) 2026, Gaspard Micol (@gmicol) <gmicol@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

ANSIBLE_METADATA = {
    "metadata_version": "1.1",
    "status": ["preview"],
    "supported_by": "community",
}

DOCUMENTATION = r"""
---
module: nd_local_user
version_added: "1.6.0"
short_description: Manage local users on Cisco Nexus Dashboard
description:
- Manage local users on Cisco Nexus Dashboard (ND).
- It supports creating, updating, deleting, gathering, and filtering local users.
author:
- Gaspard Micol (@gmicol)
options:
  config:
    description:
    - The list of the local users to configure.
    - When O(state=gathered), O(config) may be omitted to return all local users or provided with filter criteria.
      Supported gathered filter properties are O(config.login_id), O(config.email), O(config.first_name), and O(config.last_name).
      Unsupported filter properties cause the module to fail before any API requests are made.
    type: list
    elements: dict
    required: false
    suboptions:
      email:
        description:
        - The email address of the local user.
        - Optional filter for O(state=gathered).
        type: str
      login_id:
        description:
        - The login ID of the local user.
        - The O(config.login_id) must be defined when creating, updating or deleting a local user.
        - Required for local-user resources in write states.
        - Optional as a filtering criterion when O(state=gathered).
        type: str
        required: false
      first_name:
        description:
        - The first name of the local user.
        - Optional filter for O(state=gathered).
        type: str
      last_name:
        description:
        - The last name of the local user.
        - Optional filter for O(state=gathered).
        type: str
      user_password:
        description:
        - The password of the local user.
        - Password must have a minimum of 8 characters to a maximum of 64 characters.
        - Password must have three of the following; one number, one lower case character, one upper case character, one special character.
        - The O(config.user_password) must be defined when creating a new local_user.
        type: str
      reuse_limitation:
        description:
        - The number of different passwords a user must use before they can reuse a previous one.
        - It defaults to C(0) when unset during creation.
        type: int
      time_interval_limitation:
        description:
        - The minimum time period that must pass before a previous password can be reused.
        - It defaults to C(0) when unset during creation.
        type: int
      security_domains:
        description:
        - The list of Security Domains and Roles for the local user.
        - At least, one Security Domain must be defined when creating a new local user.
        type: list
        elements: dict
        suboptions:
          name:
            description:
            - The name of the Security Domain to which the local user is given access.
            type: str
            required: true
            aliases: [ security_domain_name, domain_name ]
          roles:
            description:
            - The Permission Roles of the local user within the Security Domain.
            type: list
            elements: str
            choices: [ fabric_admin, observer, super_admin, support_engineer, approver, designer ]
        aliases: [ domains ]
      remote_id_claim:
        description:
        - The remote ID claim of the local user.
        type: str
      remote_user_authorization:
        description:
        - To enable/disable the Remote User Authorization of the local user.
        - Remote User Authorization is used for signing into Nexus Dashboard when using identity providers that cannot provide authorization claims.
          Once this attribute is enabled, the local user ID cannot be used to directly login to Nexus Dashboard.
        - It defaults to C(false) when unset during creation.
        type: bool
  state:
    description:
    - The desired state of the network resources on the Cisco Nexus Dashboard.
    - Use O(state=merged) to create new resources and updates existing ones as defined in your configuration.
      Resources on ND that are not specified in the configuration will be left unchanged.
    - Use O(state=replaced) to replace the resources specified in the configuration.
    - Use O(state=overridden) to enforce the configuration as the single source of truth.
      The resources on ND will be modified to exactly match the configuration.
      Any resource existing on ND but not present in the configuration will be deleted. Use with extra caution.
    - Use O(state=deleted) to remove the resources specified in the configuration from the Cisco Nexus Dashboard.
    - Use O(state=gathered) to return local users matching O(config).
      When O(config) is omitted, all local users are returned.
    type: str
    default: merged
    choices: [ merged, replaced, overridden, deleted, gathered ]
extends_documentation_fragment:
- cisco.nd.modules
- cisco.nd.check_mode
notes:
- This module is only supported on Nexus Dashboard having version 4.2.1 or higher.
- This module is not idempotent when creating or updating a local user object when O(config.user_password) is used.
- When using O(state=overridden), admin user configuration must be specified as it cannot be deleted.
"""

EXAMPLES = r"""
- name: Create a new local user
  cisco.nd.nd_local_user:
    config:
      - email: user@example.com
        login_id: local_user
        first_name: User first name
        last_name: User last name
        user_password: localUserPassword1%
        reuse_limitation: 20
        time_interval_limitation: 10
        security_domains:
          - name: all
            roles:
              - observer
              - support_engineer
        remote_id_claim: remote_user
        remote_user_authorization: true
    state: merged
  register: result

- name: Create local user with minimal configuration
  cisco.nd.nd_local_user:
    config:
      - login_id: local_user_min
        user_password: localUserMinuser_password
        security_domains:
          - name: all
    state: merged

- name: Update local user
  cisco.nd.nd_local_user:
    config:
      - email: updateduser@example.com
        login_id: local_user
        first_name: Updated user first name
        last_name: Updated user last name
        user_password: updatedLocalUserPassword1%
        reuse_limitation: 25
        time_interval_limitation: 15
        security_domains:
          - name: all
            roles: super_admin
          - name: ansible_domain
            roles: observer
        remote_id_claim: ""
        remote_user_authorization: false
    state: replaced

- name: Delete a local user
  cisco.nd.nd_local_user:
    config:
      - login_id: local_user
    state: deleted

- name: Gather all local users
  cisco.nd.nd_local_user:
    state: gathered
  register: gathered_local_users

- name: Gather a local user by login ID
  cisco.nd.nd_local_user:
    state: gathered
    config:
      - login_id: local_user
  register: gathered_local_user
"""

RETURN = r"""
changed:
  description: Whether the task applied a change, or would apply a change in check mode.
  returned: after comparing the requested and initial configuration
  type: bool
before:
  description: Local-user configuration from the initial controller read. Empty for O(state=gathered).
  returned: after reading and validating the initial configuration
  type: list
  elements: dict
after:
  description:
  - Projected local-user configuration in check mode, or the initial configuration with acknowledged writes applied.
  - A successful response does not trigger a second controller read. Use O(state=gathered) to verify persisted settings.
  - On a later write failure this includes earlier acknowledged writes. It may omit writes whose response was lost.
  - Empty for O(state=gathered). Records follow the initial controller response order for existing users.
  returned: after reading and validating the initial configuration
  type: list
  elements: dict
gathered:
  description: Local users matching the requested filters, or all local users when no filters were supplied.
  returned: when O(state=gathered) succeeds
  type: list
  elements: dict
proposed:
  description: Configuration requested by the task, expressed using module option names.
  returned: in write states when O(output_level) is V(info) or V(debug), after initialization
  type: list
  elements: dict
diff:
  description: Configuration differences reported by the reconciler. Empty when no separate differences are reported.
  returned: in write states after initialization
  type: list
  elements: dict
logs:
  description: Diagnostic entries collected for the result.
  returned: when O(output_level) is V(debug), after initialization
  type: list
  elements: raw
api_paths:
  description: Controller request paths in call order.
  returned: on success at verbosity 2 for write calls or verbosity 3 or higher for all calls
  type: list
  elements: str
api_verbs:
  description: HTTP methods corresponding to RV(api_paths).
  returned: at the same verbosity as RV(api_paths)
  type: list
  elements: str
api_response:
  description: Controller responses corresponding to RV(api_paths).
  returned: on success at verbosity 3 or higher
  type: list
  elements: dict
api_result:
  description: Interpreted API results corresponding to RV(api_paths).
  returned: on success at verbosity 3 or higher
  type: list
  elements: dict
api_diff:
  description: Per-request differences corresponding to RV(api_paths).
  returned: on success at verbosity 3 or higher
  type: list
  elements: dict
api_metadata:
  description: Request metadata corresponding to RV(api_paths).
  returned: on success at verbosity 3 or higher
  type: list
  elements: dict
api_payload:
  description: API request bodies corresponding to RV(api_paths). Requests without a body have a null entry.
  returned: on success at verbosity 3 or higher
  type: list
  elements: raw
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import require_pydantic
from ansible_collections.cisco.nd.plugins.module_utils.models.local_user.local_user import LocalUserModel
from ansible_collections.cisco.nd.plugins.module_utils.nd_argument_specs import nd_argument_spec
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.local_user import LocalUserOrchestrator


def main() -> None:
    """Run a local-user state through the collection reconciler."""
    argument_spec = nd_argument_spec()
    argument_spec.update(LocalUserModel.get_argument_spec())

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

    nd_state_machine = None

    try:
        nd_state_machine = NDStateMachine(
            module=module,
            model_orchestrator=LocalUserOrchestrator,
        )

        nd_state_machine.manage_state()

        verbosity = getattr(module, "_verbosity", 0)
        module.exit_json(**nd_state_machine.output.format_with_verbosity(verbosity, nd_state_machine.results))

    except Exception as error:
        output = nd_state_machine.output.format() if nd_state_machine else {}
        module.fail_json(msg=f"Module execution failed: {error}", **output)


if __name__ == "__main__":
    main()
