# Copyright: (c) 2026, Cisco and/or its affiliates.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

from ansible.module_utils.common.arg_spec import ArgumentSpecValidator

from ansible_collections.cisco.nd.plugins.module_utils.common.secret_module import SecretAwareAnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.models.base import _strip_none_values


class FabricAnsibleModule(SecretAwareAnsibleModule):
    """Validate the public defaults and preserve supplied fabric input for Pydantic."""

    def __init__(self, *, sparse_config_spec: dict, **kwargs) -> None:
        self._sparse_config_spec = sparse_config_spec
        self._supplied_config = None
        self._supplied_config_loaded = False
        super().__init__(**kwargs)
        if not self._supplied_config_loaded:
            self.fail_json(msg="Unable to validate the originally supplied fabric config")
        self.params["config"] = self._supplied_config

    def _load_params(self) -> None:
        """Use Ansible's native decoder to capture config before it injects defaults."""
        super()._load_params()
        config = self.params.get("config")
        if config is None:
            self._supplied_config_loaded = True
            return

        validator = ArgumentSpecValidator({"config": self._sparse_config_spec})
        validation = validator.validate({"config": config})
        if validation.errors.messages:
            # Let Ansible report invalid input using its normal error handling and redaction.
            # The initializer still fails if the default-bearing spec accepts the invalid input.
            return

        self._supplied_config = validation.validated_parameters["config"]
        self._supplied_config_loaded = True
        # Ansible type-checks null when an option has a concrete default. Preserve the
        # fabric convention that null is omitted, and restore the sparse copy after validation.
        self.params["config"] = _strip_none_values(self._supplied_config)
