# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Project sensitive arguments for Ansible's early diagnostic output."""

from __future__ import annotations

from ansible.module_utils.basic import AnsibleModule

from ansible_collections.cisco.nd.plugins.module_utils.rest.redaction import get_redactor


class SecretInputModule(AnsibleModule):
    """Use a resource's input projection for Ansible invocation logging and results.

    The superclass validates and retains the original arguments. Keeping the
    projection at the two output hooks also covers validation failures during
    the superclass constructor. Unknown values stay out of Ansible's global
    no-log value set, where a value like ``"1"`` could mask unrelated fields.
    """

    def __init__(self, *, input_projection, malformed_input=False, **kwargs):
        self._input_projection = input_projection
        self._malformed_input = malformed_input
        super().__init__(**kwargs)
        self._malformed_input = False

    def _log_invocation(self):
        private_params = self.params
        self.params = self._input_projection(private_params)
        try:
            super()._log_invocation()
        finally:
            self.params = private_params

    def _return_formatted(self, kwargs):
        invocation = kwargs.get("invocation") or {}
        kwargs["invocation"] = {
            **invocation,
            "module_args": self._input_projection(invocation.get("module_args", getattr(self, "params", {}))),
        }
        if self._malformed_input and kwargs.get("failed"):
            # A malformed protected container may appear as an unparsed string
            # in type-conversion diagnostics. Report the failure without it.
            kwargs = {
                "failed": True,
                "msg": "Invalid arguments for a task with malformed sensitive input. Check the configuration and template value types.",
                "invocation": kwargs["invocation"],
            }
        elif kwargs.get("failed") and "exception" in kwargs:
            # Some Ansible versions include the original exception message
            # in a formatted traceback, independent of the sanitized msg.
            traceback = kwargs.pop("exception")
            if isinstance(traceback, str):
                kwargs["exception"] = get_redactor(self).redact_text(traceback)
        super()._return_formatted(kwargs)
