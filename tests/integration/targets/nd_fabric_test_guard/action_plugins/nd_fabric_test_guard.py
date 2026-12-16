# Copyright: (c) 2026, Cisco and/or its affiliates.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

from ansible.errors import AnsibleActionFail
from ansible.module_utils.connection import Connection, ConnectionError
from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    """Control the fixture guard in the same persistent socket as the real modules."""

    _supports_check_mode = True

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        socket = self._connection.socket_path
        if not socket:
            raise AnsibleActionFail("Fabric integration tests require a guarded HTTPAPI socket")

        connection = Connection(socket)
        operation = self._task.args["operation"]
        try:
            if operation == "begin":
                result.update(connection.fabric_test_begin(self._task.args["fabrics"]))
            elif operation == "cleanup":
                result.update(connection.fabric_test_cleanup(self._task.args["run_token"], self._task.args["name"]))
            elif operation == "finish":
                result.update(connection.fabric_test_finish(self._task.args["run_token"]))
            else:
                raise AnsibleActionFail(f"Unknown fabric test guard operation: {operation!r}")
        except ConnectionError as error:
            raise AnsibleActionFail(f"Guarded fabric test {operation} failed: {error}") from error
        return result
