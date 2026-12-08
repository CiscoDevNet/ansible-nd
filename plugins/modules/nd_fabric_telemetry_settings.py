#!/usr/bin/python

# Copyright: (c) 2026, Matt Tarkington (@mtarking)
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

DOCUMENTATION = r"""
---
module: nd_fabric_telemetry_settings
version_added: "2.0.0"
short_description: Manage telemetry settings on an existing Nexus Dashboard fabric
description:
- Manage analysis, flow collection, microburst detection, and NAS export on an existing Cisco Nexus Dashboard fabric.
- Run the fabric-type module first to create or replace the fabric, then use this module to apply the telemetry settings.
  A later fabric-type task with C(state=replaced) can reset telemetry settings it omits.
- Each update carries forward the current writable fabric configuration and applies changes to the supported telemetry settings.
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
    - V(merged) updates supplied telemetry settings and preserves omitted values.
    - V(replaced) applies the supplied values and resets omitted settings managed by this module to the defaults for the fabric type.
    - V(deleted) resets the managed telemetry settings to the defaults for the fabric type and clears the NAS export configuration.
    - V(gathered) reads the applicable telemetry settings on the named fabric.
    type: str
    choices: [merged, replaced, deleted, gathered]
    default: merged
  settings:
    description:
    - Telemetry settings for the named fabric.
    - Required with O(state=merged) or O(state=replaced). Omit with O(state=deleted) or O(state=gathered).
    type: dict
    suboptions:
      analysis_settings:
        description:
        - Telemetry analysis settings.
        type: dict
        suboptions:
          is_enabled:
            description:
            - Enable telemetry analysis.
            type: bool
      flow_collection:
        description:
        - Telemetry flow collection settings.
        type: dict
        suboptions:
          traffic_analytics:
            description:
            - Traffic analytics mode.
            type: str
            choices: [compatibility, disabled, enabled]
          traffic_analytics_scope:
            description:
            - Scope of traffic analytics.
            type: str
            choices: [interFabric, interFabricAndExternal, intraFabric]
          udp_categorization:
            description:
            - UDP categorization mode.
            type: str
            choices: [disabled, enabled]
      microburst:
        description:
        - Microburst detection settings.
        type: dict
        suboptions:
          microburst:
            description:
            - Enable microburst detection.
            type: bool
          sensitivity:
            description:
            - Microburst sensitivity level when detection is enabled.
            type: str
            choices: [high, low, medium]
      nas:
        description:
        - NAS flow export settings.
        type: dict
        suboptions:
          server:
            description:
            - Name of an existing NAS destination on Nexus Dashboard.
            type: str
          export_settings:
            description:
            - NAS export format and content settings.
            type: dict
            suboptions:
              export_format:
                description:
                - Format of exported flow data.
                type: str
                choices: [json]
              export_type:
                description:
                - Amount of flow data to export.
                type: str
                choices: [base, full]
notes:
- Supports standalone iBGP VXLAN, AI iBGP VXLAN, eBGP VXLAN, AI eBGP VXLAN, Campus iBGP VXLAN, and External fabrics
  on Nexus Dashboard 4.2.1 and 4.3.1.
- Nexus Dashboard determines feature readiness. Complete switch onboarding and configuration generation first where the telemetry feature requires them.
- Scope is limited to the options under O(settings). Fabric identity, top-level telemetry collection settings, energy cost,
  and external streaming are managed separately.
"""

EXAMPLES = r"""
- name: Update microburst detection on an existing fabric
  cisco.nd.nd_fabric_telemetry_settings:
    fabric_name: dc1
    settings:
      microburst:
        microburst: true
        sensitivity: medium

- name: Set telemetry configuration for an existing fabric
  cisco.nd.nd_fabric_telemetry_settings:
    fabric_name: dc1
    state: replaced
    settings:
      flow_collection:
        traffic_analytics: disabled
        udp_categorization: disabled

- name: Preview resetting managed telemetry settings on an existing fabric
  cisco.nd.nd_fabric_telemetry_settings:
    fabric_name: dc1
    state: deleted
  check_mode: true
  register: telemetry_reset

- name: Read the current telemetry settings
  cisco.nd.nd_fabric_telemetry_settings:
    fabric_name: dc1
    state: gathered
  register: telemetry
"""

RETURN = r"""
changed:
  description:
  - Whether the managed telemetry settings changed, or would change in check mode.
  - On failure, V(true) means Nexus Dashboard accepted the update before verification failed.
  returned: always
  type: bool
before:
  description: The managed telemetry settings read before reconciliation.
  returned: on success for O(state=merged), O(state=replaced), and O(state=deleted)
  type: dict
  sample:
    analysis_settings:
      is_enabled: true
after:
  description: The managed telemetry settings after reconciliation, or the planned settings in check mode.
  returned: on success for O(state=merged), O(state=replaced), and O(state=deleted)
  type: dict
  sample:
    analysis_settings:
      is_enabled: false
gathered:
  description: The current managed telemetry settings with the same option names as O(settings).
  returned: on success for O(state=gathered)
  type: dict
  sample:
    analysis_settings:
      is_enabled: false
msg:
  description: An error message explaining why the requested operation failed.
  returned: on failure
  type: str
  sample: ND accepted the fabric PUT, but fresh GETs did not confirm the requested settings
"""

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_fabric.settings import run_fabric_settings_module


def main() -> None:
    run_fabric_settings_module("telemetrySettings", AnsibleModule)


if __name__ == "__main__":
    main()
