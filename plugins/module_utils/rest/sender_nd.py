# Copyright: (c) 2026, Allen Robel (@arobel) <arobel@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""
Sender module conforming to SenderProtocol.

See plugins/module_utils/protocol_sender.py for the protocol definition.
"""

# isort: off
# fmt: off
from __future__ import (absolute_import, division, print_function)
from __future__ import annotations
# fmt: on
# isort: on

# pylint: disable=invalid-name

# pylint: enable=invalid-name

import copy
import inspect
import json
import logging
from typing import Any, Optional, Union

from ansible.module_utils.basic import AnsibleModule  # type: ignore
from ansible.module_utils.connection import Connection  # type: ignore
from ansible.module_utils.connection import ConnectionError as AnsibleConnectionError
from ansible_collections.cisco.nd.plugins.module_utils.common.secrets import (
    collect_log_secret_values,
    mask_log_error,
    mask_log_fields,
)
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum


class SensitiveRequestLoggingError(ValueError):
    """Ansible persistent connection logging could expose a sensitive request."""


class Sender:
    """
    # Summary

    An injected dependency for `RestSend` which implements the
    `sender` interface.  Responses are retrieved using the Ansible HttpApi plugin.

    For the `sender` interface definition, see `plugins/module_utils/protocol_sender.py`.

    ## Raises

    -   `ValueError` if:
            -   `ansible_module` is not set.
            -   `path` is not set.
            -   `verb` is not set.
    -   `TypeError` if:
            -   `ansible_module` is not an instance of AnsibleModule.
            -   `payload` is not a `dict`.
            -   `response` is not a `dict`.

    ## Usage

    `ansible_module` is an instance of `AnsibleModule`.

    ```python
    sender = Sender()
    try:
        sender.ansible_module = ansible_module
        rest_send = RestSend()
        rest_send.sender = sender
    except (TypeError, ValueError) as error:
        handle_error(error)
    # etc...
    # See rest_send.py for RestSend() usage.
    ```
    """

    def __init__(
        self,
        ansible_module: Optional[AnsibleModule] = None,
        verb: Optional[HttpVerbEnum] = None,
        path: Optional[str] = None,
        payload: Optional[dict[str, Any]] = None,
    ) -> None:
        self.class_name = self.__class__.__name__

        self.log = logging.getLogger(f"nd.{self.class_name}")

        self._ansible_module: Optional[AnsibleModule] = ansible_module
        self._connection: Optional[Connection] = None

        self._path: Optional[str] = path
        self._payload: Optional[Union[dict, list]] = payload
        self._response: Optional[dict[str, Any]] = None
        self._verb: Optional[HttpVerbEnum] = verb
        self.sensitive_payload = False

        msg = "ENTERED Sender(): "
        self.log.debug(msg)

    def _get_caller_name(self) -> str:
        """
        # Summary

        Get the name of the method that called the current method.

        ## Raises

        None

        ## Returns

        - `str`: The name of the calling method
        """
        return inspect.stack()[2][3]

    def commit(self) -> None:
        """
        # Summary

        Send the request to the controller

        ## Raises

        -  `ValueError` if there is an error with the connection to the controller.

        ## Properties read

        -   `verb`: HTTP verb e.g. GET, POST, PATCH, PUT, DELETE
        -   `path`: HTTP path e.g. /api/v1/some_endpoint
        -   `payload`: Optional HTTP payload

        ## Properties written

        -   `response`: raw response from the controller
        """
        method_name = "commit"
        caller = self._get_caller_name()

        connection = self._get_connection()

        msg = f"{self.class_name}.{method_name}: "
        msg += f"caller: {caller}.  "
        msg += "Calling Connection().send_request: "
        msg += f"verb {self.verb.value}, path {self.path}"
        try:
            if self.sensitive_payload:
                self.log.debug(msg)
                data = json.dumps(self.payload) if self.payload is not None else None
                response = connection.send_request(self.verb.value, self.path, data, sensitive_payload=True)
            elif self.payload is None:
                self.log.debug(msg)
                response = connection.send_request(self.verb.value, self.path)
            else:
                msg += ", payload: "
                msg += f"{json.dumps(mask_log_fields(self.payload), indent=4, sort_keys=True)}"
                self.log.debug(msg)
                response = connection.send_request(
                    self.verb.value,
                    self.path,
                    json.dumps(self.payload),
                )
            # Normalize response: if JSON parsing failed, DATA will be None
            # and raw content will be in the "raw" key. Convert to consistent format.
            no_log_values = getattr(self.ansible_module, "no_log_values", None)
            if isinstance(no_log_values, set):
                no_log_values.update(collect_log_secret_values(response))
            response = self._normalize_response(response)
            self.response = response
        except Exception as error:
            error_kind = "ConnectionError" if isinstance(error, AnsibleConnectionError) else "Unexpected error"
            msg = f"{self.class_name}.{method_name}: {error_kind} occurred"
            if self.sensitive_payload:
                msg += f" during {self.verb.value} {self.path}"
                self.log.error(msg)
                raise ValueError(msg) from None
            detail = mask_log_fields(str(error), self.payload, self.ansible_module.params, getattr(error, "response_payload", None))
            msg += f": {detail}"
            self.log.error(msg)
            if detail != str(error):
                raise ValueError(msg) from None
            raise ValueError(msg) from error

    def _get_connection(self) -> Connection:
        if self._connection is not None:
            return self._connection
        connection = Connection(self.ansible_module._socket_path)  # pylint: disable=protected-access
        if self.sensitive_payload:
            # The Ansible persistent process can log complete RPC traffic before it reaches the HTTPAPI plugin.
            try:
                log_messages = connection.get_option("persistent_log_messages")
            except Exception:
                raise SensitiveRequestLoggingError("Unable to verify that Ansible persistent connection logging is disabled") from None
            if log_messages is not False:
                raise SensitiveRequestLoggingError("Disable ansible_persistent_log_messages before managing sensitive fabric settings")
        try:
            connection.set_params(self.ansible_module.params)
        except Exception:
            if self.sensitive_payload:
                raise ValueError("Unable to set parameters on the Ansible HTTPAPI connection") from None
            raise
        self._connection = connection
        return connection

    def get_build_version(self) -> Optional[str]:
        """Return the ND controller build version using the sender's version hook."""
        return self.get_version()

    def get_version(self) -> Optional[str]:
        """Return the ND controller build version (e.g. ``"4.2.1.10"``) via the HttpApi plugin."""
        connection = self._get_connection()
        getter = getattr(connection, "get_build_version", None)
        if not callable(getter):
            return connection.get_version("nd")
        return getter("nd")

    def get_product_version(self) -> Optional[str]:
        """Return the ND product release (e.g. ``"4.3.1a"``) via the HttpApi plugin."""
        connection = self._get_connection()
        getter = getattr(connection, "get_product_version", None)
        if not callable(getter):
            return None
        return getter("nd")

    def _normalize_response(self, response: dict) -> dict:
        """
        # Summary

        Normalize the HttpApi response to ensure consistent format.

        If the HttpApi plugin failed to parse the response as JSON, the
        `DATA` key will be None and the raw response content will be in
        the `raw` key. This method converts such responses to a consistent
        format where `DATA` contains a dict with the raw content.

        ## Parameters

        -   `response`: The response dict from the HttpApi plugin.

        ## Returns

        The normalized response dict.
        """
        if response.get("DATA") is None and response.get("raw") is not None:
            response["DATA"] = {"raw_response": response.get("raw")}
            # If MESSAGE is just the HTTP reason phrase, enhance it
            if response.get("MESSAGE") in ("OK", None):
                response["MESSAGE"] = "Response could not be parsed as JSON"
        return response

    @property
    def ansible_module(self) -> AnsibleModule:
        """
        # Summary

        The AnsibleModule instance to use for this sender.

        ## Raises

        -   `ValueError` if ansible_module is not set.
        """
        if self._ansible_module is None:
            msg = f"{self.class_name}.ansible_module: "
            msg += "ansible_module must be set before accessing ansible_module."
            raise ValueError(msg)
        return self._ansible_module

    @ansible_module.setter
    def ansible_module(self, value: AnsibleModule):
        self._ansible_module = value

    @property
    def path(self) -> str:
        """
        # Summary

        Endpoint path for the REST request.

        ## Raises

        -   getter: `ValueError` if `path` is not set before accessing.

        ## Example

        ``/appcenter/cisco/ndfc/api/v1/...etc...``
        """
        if self._path is None:
            msg = f"{self.class_name}.path: "
            msg += "path must be set before accessing path."
            raise ValueError(msg)
        return self._path

    @path.setter
    def path(self, value: str):
        self._path = value

    @property
    def payload(self) -> Optional[Union[dict, list]]:
        """
        # Summary

        Return the payload to send to the controller

        Usually a JSON object (``dict``); a ``list`` is also accepted for
        endpoints whose request body is a top-level JSON array.

        ## Raises
        -   `TypeError` if value is not a `dict`, `list`, or None.
        """
        return self._payload

    @payload.setter
    def payload(self, value: Optional[Union[dict, list]]):
        method_name = "payload"
        if value is not None and not isinstance(value, (dict, list)):
            msg = f"{self.class_name}.{method_name}: "
            msg += f"{method_name} must be a dict, list, or None. "
            msg += f"Got type {type(value).__name__}, "
            msg += f"value {value}."
            raise TypeError(msg)
        self._payload = value

    @property
    def response(self) -> dict:
        """
        # Summary

        The response from the controller.

        -   getter: Return a deepcopy of `response`
        -   setter: Set `response`

        ## Raises

        -   getter: `ValueError` if response is not set.
        -   setter: `TypeError` if value is not a `dict`.
        """
        if self._response is None:
            msg = f"{self.class_name}.response: "
            msg += "response must be set before accessing response."
            raise ValueError(msg)
        return copy.deepcopy(self._response)

    @response.setter
    def response(self, value: dict):
        method_name = "response"
        if not isinstance(value, dict):
            msg = f"{self.class_name}.{method_name}: "
            msg += f"{method_name} must be a dict. "
            msg += f"Got type {type(value).__name__}, "
            msg += f"value {value}."
            raise TypeError(msg)
        self._response = value

    @property
    def verb(self) -> HttpVerbEnum:
        """
        # Summary

        HTTP method for the REST request.

        ## Raises

        -   getter: `ValueError` if verb is not set.
        -   setter: `TypeError` if value is not a `HttpVerbEnum`.
        """
        if self._verb is None:
            msg = f"{self.class_name}.verb: "
            msg += "verb must be set before accessing verb."
            raise ValueError(msg)
        return self._verb

    @verb.setter
    def verb(self, value: HttpVerbEnum):
        method_name = "verb"
        if value not in HttpVerbEnum.values():
            msg = f"{self.class_name}.{method_name}: "
            msg += f"{method_name} must be one of {HttpVerbEnum.values()}. "
            msg += f"Got {value}."
            raise TypeError(msg)
        self._verb = value
