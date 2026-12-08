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
- Run the fabric-type module first to create or replace the fabric, then use this module to apply the external streaming settings.
  A later fabric-type task with C(state=replaced) can reset external streaming settings it omits.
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
        - Use V(html) or V(text) for C(format), and an integer for C(collectionFrequencyInDays).
        - If supplied, C(receiverEmail) is a list of email addresses, C(startDate) is an RFC 3339 timestamp, and C(onlyIncludeActiveAlerts) is a boolean.
        type: list
        elements: dict
      message_bus:
        description:
        - List of message bus streaming configurations that reference existing destinations.
        - The profile's C(collectionType) accepts V(alertsAndEvents) or V(usage).
        type: list
        elements: dict
      syslog:
        description:
        - Syslog streaming configuration that references existing destinations.
        - C(servers) is a list of configured syslog destination names.
        type: dict
      webhooks:
        description:
        - List of webhook streaming configurations that reference existing destinations.
        - Use C(destination) to identify a configured webhook destination.
        type: list
        elements: dict
notes:
- Supports standalone iBGP VXLAN, AI iBGP VXLAN, eBGP VXLAN, AI eBGP VXLAN, Campus iBGP VXLAN, and External fabrics
  on Nexus Dashboard 4.2.1 and 4.3.1.
- Configure the destinations and complete any applicable licensing and service prerequisites before enabling streaming.
- Email streaming on Nexus Dashboard 4.3.1 requires its Intersight device connector.
- Email and message bus profiles that supply C(collectionSettings) must specify its C(collectionType).
  V(basic) uses severity lists for anomalies and advisories. V(advanced) groups those lists by category.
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

- name: Preview replacing external streaming with one webhook destination
  cisco.nd.nd_fabric_external_streaming_settings:
    fabric_name: dc1
    state: replaced
    settings:
      webhooks:
        - destination: operations-webhook
          collectionSettings:
            anomalies: [critical, major]
  check_mode: true
  register: streaming_replacement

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
  description:
  - Whether the external streaming settings changed, or would change in check mode.
  - On failure, V(true) means Nexus Dashboard accepted the update before verification failed.
  returned: always
  type: bool
before:
  description: The external streaming settings read before reconciliation.
  returned: on success for O(state=merged), O(state=replaced), and O(state=deleted)
  type: dict
  sample:
    webhooks:
      - destination: operations-webhook
        collectionSettings:
          anomalies: [critical]
      - destination: test-webhook
        collectionSettings:
          anomalies: [critical]
after:
  description: The external streaming settings after reconciliation, or the planned settings in check mode.
  returned: on success for O(state=merged), O(state=replaced), and O(state=deleted)
  type: dict
  sample:
    webhooks:
      - destination: operations-webhook
        collectionSettings:
          anomalies: [critical, major]
gathered:
  description: The current external streaming settings with the same option names as O(settings).
  returned: on success for O(state=gathered)
  type: dict
  sample:
    webhooks:
      - destination: operations-webhook
        collectionSettings:
          anomalies: [critical, major]
msg:
  description: An error message explaining why the requested operation failed.
  returned: on failure
  type: str
  sample: "Invalid fabric settings at email.0.format (expected 'html' or 'text')"
"""

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_fabric.settings import run_fabric_settings_module


def main() -> None:
    run_fabric_settings_module("externalStreamingSettings", AnsibleModule)


if __name__ == "__main__":
    main()
