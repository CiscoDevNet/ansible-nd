# Copyright: (c) 2026, Cisco Systems
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Compare Network attachment names using the module's own normalization."""

from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.network_attachment_manager import NetworkAttachmentManager

DOCUMENTATION = r"""
name: nd_network_interface_name
short_description: Normalize a Network attachment name for integration assertions
version_added: "1.0.0"
description:
  - Uses the Network attachment comparator's interface selector normalization.
  - Does not change the interface name in a controller request.
author:
  - Akshayanat C S (@achengam)
options:
  _input:
    description: Interface name, selector, or list of names to compare.
    type: raw
    required: true
"""

EXAMPLES = r"""
- ansible.builtin.assert:
    that:
      - "'eth1/61' | cisco.nd.tests.integration.nd_network_interface_name == 'Ethernet1/61'"
      - "['eth1/61'] | cisco.nd.tests.integration.nd_network_interface_name == ['Ethernet1/61']"
"""

RETURN = r"""
_value:
  description: The comparison spelling of the interface selector or list of selectors.
  type: raw
"""


def normalize_names(value):
    """Normalize one name or a list without dropping or reordering any ports."""
    normalize = NetworkAttachmentManager.normalize_attachment_interface_name
    return [normalize(item) for item in value] if isinstance(value, list) else normalize(value)


class FilterModule:
    """Expose only the name comparison needed by the integration harness."""

    def filters(self):
        """Register the filter with Ansible."""
        return {"nd_network_interface_name": normalize_names}
