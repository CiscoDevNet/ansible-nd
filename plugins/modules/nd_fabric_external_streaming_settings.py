#!/usr/bin/python

# Copyright: (c) 2026, Matt Tarkington (@mtarking)
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

DOCUMENTATION = r"""
---
module: nd_fabric_external_streaming_settings
version_added: "2.0.0"
short_description: Manage external streaming on an existing Nexus Dashboard fabric
description:
- Manage email, message bus, syslog, and webhook streaming on an existing Cisco Nexus Dashboard fabric.
- Each update carries forward the current writable fabric configuration and applies changes to the external streaming settings.
- The module fails before updating if it cannot safely preserve the rest of the writable fabric configuration.
- After an accepted update, the module reads the fabric again to confirm the requested settings and check for changes outside the managed settings block.
author:
- Matt Tarkington (@mtarking)
extends_documentation_fragment:
- cisco.nd.fabric_settings
- cisco.nd.check_mode
options:
  state:
    description:
    - V(merged) updates supplied streaming settings and preserves omitted values. Each supplied destination list or syslog mapping is applied as a whole.
    - V(replaced) sets the complete external streaming configuration. Omitted settings reset to empty or disabled values.
    - V(deleted) clears the external streaming settings on the named fabric. The destinations themselves remain available on Nexus Dashboard.
    - V(gathered) reads the external streaming settings on the named fabric.
    type: str
    choices: [merged, replaced, deleted, gathered]
    default: merged
  settings:
    description:
    - External streaming settings for the named fabric. The destination dictionaries use Nexus Dashboard API field names.
    - Required with O(state=merged) or O(state=replaced). Omit with O(state=deleted) or O(state=gathered).
    type: dict
    suboptions:
      email:
        description:
        - List of email streaming configurations.
        type: list
        elements: dict
      message_bus:
        description:
        - List of message bus streaming configurations that reference existing destinations.
        type: list
        elements: dict
      syslog:
        description:
        - Syslog streaming configuration that references existing destinations.
        type: dict
      webhooks:
        description:
        - List of webhook streaming configurations that reference existing destinations.
        type: list
        elements: dict
notes:
- Supports standalone iBGP VXLAN, AI iBGP VXLAN, eBGP VXLAN, AI eBGP VXLAN, Campus iBGP VXLAN, and External fabrics
  on Nexus Dashboard 4.2.1 and 4.3.1.
- Configure the destinations and complete any applicable licensing and service prerequisites before enabling streaming.
- Email streaming on Nexus Dashboard 4.3.1 requires its Intersight device connector.
"""

EXAMPLES = r"""
- name: Set the webhook configuration for an existing fabric
  cisco.nd.nd_fabric_external_streaming_settings:
    fabric_name: dc1
    state: merged
    settings:
      webhooks:
        - destination: operations-webhook
          collectionSettings:
            advisories: [critical, major]
            anomalies: [critical, major]

- name: Clear the external streaming configuration from an existing fabric
  cisco.nd.nd_fabric_external_streaming_settings:
    fabric_name: dc1
    state: deleted

- name: Read the current external streaming settings
  cisco.nd.nd_fabric_external_streaming_settings:
    fabric_name: dc1
    state: gathered
  register: streaming
"""

RETURN = r"""
changed:
  description: Whether the external streaming settings changed, or would change in check mode.
  returned: always
  type: bool
before:
  description: The external streaming settings read before reconciliation.
  returned: for update states
  type: dict
after:
  description: The external streaming settings after reconciliation, or the planned settings in check mode.
  returned: for update states
  type: dict
gathered:
  description: The current external streaming settings with the same option names as O(settings).
  returned: when O(state=gathered)
  type: dict
"""

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_fabric.settings import run_fabric_settings_module


def main() -> None:
    run_fabric_settings_module("externalStreamingSettings", AnsibleModule)


if __name__ == "__main__":
    main()
