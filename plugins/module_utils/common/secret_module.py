# Copyright: (c) 2026, Cisco Systems, Inc.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Ansible module boundary that masks registered secrets in output."""

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.cisco.nd.plugins.module_utils.common.secrets import collect_log_secret_values, mask_log_fields


class SecretAwareAnsibleModule(AnsibleModule):
    """Register secrets before Ansible logs invocation and before it formats output."""

    def _register_secret_values(self, data):
        if isinstance(getattr(self, "no_log_values", None), set):
            self.no_log_values.update(collect_log_secret_values(data))

    def _log_invocation(self):
        self._register_secret_values(self.params)
        super()._log_invocation()

    def _return_formatted(self, kwargs):
        params = getattr(self, "params", {})
        self._register_secret_values(params)
        self._register_secret_values(kwargs)
        super()._return_formatted(mask_log_fields(kwargs, params))
