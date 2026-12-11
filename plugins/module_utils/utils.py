# Copyright: (c) 2026, Gaspard Micol (@gmicol) <gmicol@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, annotations, division, print_function

import logging
from copy import deepcopy
from typing import Any

from ansible_collections.cisco.nd.plugins.module_utils.common.secrets import mask_log_fields
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics_actions_config_save import (
    EpFabricConfigSavePost,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics_actions_deploy import (
    EpFabricDeployPost,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics_switchactions import (
    EpManageFabricsSwitchActionsDeployPost,
)
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum, OperationType

# Ansible's placeholder for masked secret values. Used to keep secret keys visible
# in module output while hiding their values (instead of dropping the key).
NO_LOG_PLACEHOLDER = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"


def sanitize_dict(dict_to_sanitize, keys=None, values=None, recursive=True, remove_none_values=True):
    if keys is None:
        keys = []
    if values is None:
        values = []

    result = deepcopy(dict_to_sanitize)
    for k, v in dict_to_sanitize.items():
        if k in keys:
            del result[k]
        elif v in values or (v is None and remove_none_values):
            del result[k]
        elif isinstance(v, dict) and recursive:
            result[k] = sanitize_dict(v, keys, values)
        elif isinstance(v, list) and recursive:
            for index, item in enumerate(v):
                if isinstance(item, dict):
                    result[k][index] = sanitize_dict(item, keys, values)
    return result


def issubset(subset: Any, superset: Any) -> bool:
    """Check if subset is contained in superset."""
    if type(subset) is not type(superset):
        return False

    if not isinstance(subset, dict):
        if isinstance(subset, list):
            if len(subset) != len(superset):
                return False

            remaining = list(superset)
            for item in subset:
                for index, candidate in enumerate(remaining):
                    if issubset(item, candidate) and issubset(candidate, item):
                        del remaining[index]
                        break
                else:
                    return False
            return True
        return subset == superset

    for key, value in subset.items():
        if value is None:
            continue

        if key not in superset:
            return False

        if not issubset(value, superset[key]):
            return False

    return True


def prune_to_spec(data: Any, options_spec: dict) -> Any:
    """Prune a dict to only the keys defined by an Ansible argument spec.

    Why this exists: read-only ``gathered`` output is meant to be copy-pasted
    back as ``config``. The model can carry more than the module exposes
    (response-only fields such as ``link_id``), and Ansible validates suboptions
    at every nesting level, so any stray key would fail with "Unsupported
    parameters". Pruning to the argument spec guarantees a clean round-trip.

    Walks ``data`` in lockstep with ``options_spec`` (an argument spec
    ``options`` mapping) and keeps only keys the spec declares, recursing into
    nested ``dict`` and ``list`` of ``dict`` suboptions that carry their own
    ``options``. Suboptions without an ``options`` mapping (scalars, lists of
    scalars, free-form dicts) are copied verbatim; recursion stops there so
    free-form content (e.g. ``template_inputs``) is preserved untouched.

    ``no_log`` suboptions are masked to ``NO_LOG_PLACEHOLDER`` (the key stays
    visible so the reader knows the field is set, but the secret value is never
    surfaced from an API read).
    """
    if not isinstance(data, dict):
        return data

    pruned = {}
    for key, value in data.items():
        if key not in options_spec:
            continue

        sub_spec = options_spec[key]
        if isinstance(sub_spec, dict) and sub_spec.get("no_log"):
            pruned[key] = NO_LOG_PLACEHOLDER
            continue

        sub_options = sub_spec.get("options") if isinstance(sub_spec, dict) else None

        if sub_options and sub_spec.get("type") == "dict":
            pruned[key] = prune_to_spec(value, sub_options) if isinstance(value, dict) else value
        elif sub_options and sub_spec.get("type") == "list" and sub_spec.get("elements") == "dict":
            pruned[key] = [prune_to_spec(item, sub_options) for item in value] if isinstance(value, list) else value
        else:
            pruned[key] = value

    return pruned


def _is_effectively_empty(value: Any) -> bool:
    """
    # Summary

    Return `True` when `value` carries no user-visible content: `None`, `""`, `[]`, `{}`, or a dict whose values are all themselves effectively empty.
    ND echoes such empty markers for fields the user never configured, so `has_removals` must not treat them as removable values.

    ## Raises

    None
    """
    # Lists are only empty-normalized when literally `[]` -- a list of empty markers ([""], [{}]) is NOT collapsed,
    # unlike the dict branch below. ND has only been observed echoing literal `[]` for never-configured list fields;
    # collapsing non-empty lists without lab evidence could mask a real pending removal.
    if value is None or value == "" or value == [] or value == {}:
        return True
    if isinstance(value, dict):
        return all(_is_effectively_empty(item) for item in value.values())
    return False


def has_removals(existing_data: Any, proposed_data: Any) -> bool:
    """
    # Summary

    Return `True` when `existing_data` carries a non-empty key that is absent from `proposed_data` (issue #410: the reverse pass for
    `replaced`/`overridden` diff classification). Only key *presence* is examined -- value differences between keys present on both
    sides are the forward `issubset` pass's job. Keys whose existing value is effectively empty (`None`, `""`, `[]`, `{}`, or a dict
    of only such values) are normalized to absent, so ND-echoed empty markers for never-configured fields do not break idempotency.
    Recurses into dicts present on both sides; non-dict inputs (including a dict/non-dict type conflict, which the forward pass
    already classifies as changed) report no removals.

    ## Raises

    None
    """
    if not isinstance(existing_data, dict) or not isinstance(proposed_data, dict):
        return False

    for key, value in existing_data.items():
        if _is_effectively_empty(value):
            continue
        if key not in proposed_data:
            return True
        # Recurse into dicts only -- lists are deliberately not descended into. A removal inside a list element
        # (e.g. a nested dict that loses a key) is already caught by the forward `issubset` pass, which matches
        # list elements bidirectionally, so any element divergence classifies as changed there; a wholly-omitted
        # list key is caught by the key-presence check above.
        if isinstance(value, dict) and has_removals(value, proposed_data[key]):
            return True

    return False


def remove_unwanted_keys(data: dict, unwanted_keys: list[str | list[str]]) -> dict:
    """Remove unwanted keys from dict (supports nested paths)."""
    data = deepcopy(data)

    for key in unwanted_keys:
        if isinstance(key, str):
            if key in data:
                del data[key]

        elif isinstance(key, list) and len(key) > 0:
            try:
                parent = data
                for k in key[:-1]:
                    if isinstance(parent, dict) and k in parent:
                        parent = parent[k]
                    else:
                        break
                else:
                    if isinstance(parent, dict) and key[-1] in parent:
                        del parent[key[-1]]
            except (KeyError, TypeError, IndexError):
                pass

    return data


def register_action_api_call(
    results: Any,
    request_path: str,
    payload: dict[str, Any],
    return_code: int | None,
    message: str,
    success: bool,
    changed: bool,
    method: str = "POST",
) -> None:
    """
    Register a single save/deploy API call into a Results instance.

    Keeps response/result shape consistent across modules that use Allen's
    Results Framework.
    """
    results.response_current = {
        "RETURN_CODE": return_code if return_code is not None else -1,
        "METHOD": method,
        "REQUEST_PATH": request_path,
        "MESSAGE": message,
        "DATA": payload,
    }
    results.result_current = {"success": success, "changed": changed}
    # Save/deploy are write actions. Results defaults to the read-only QUERY
    # operation type, which makes _determine_if_changed() discard the explicit
    # changed flag and under-report changed for save/deploy.
    results.operation_type = OperationType.UPDATE
    results.register_api_call()


class FabricUtils:
    """
    Shared helper for generic fabric-level metadata and config actions.
    """

    def __init__(self, nd_module: Any, fabric_name: str) -> None:
        self.nd = nd_module
        self.fabric_name = fabric_name

    @staticmethod
    def build_config_save_path(fabric_name: str) -> str:
        """
        Build /actions/configSave endpoint path for the given fabric.
        """
        endpoint = EpFabricConfigSavePost(fabric_name=fabric_name)
        return endpoint.path

    @staticmethod
    def build_config_deploy_path(fabric_name: str, force_show_run: bool = True) -> str:
        """
        Build /actions/deploy endpoint path for the given fabric.
        """
        endpoint = EpFabricDeployPost(fabric_name=fabric_name)
        path = endpoint.path
        if force_show_run:
            separator = "&" if "?" in path else "?"
            path = f"{path}{separator}forceShowRun=true"
        return path

    @property
    def config_save_path(self) -> str:
        return self.build_config_save_path(self.fabric_name)

    def config_deploy_path(self, force_show_run: bool = True) -> str:
        return self.build_config_deploy_path(self.fabric_name, force_show_run=force_show_run)

    def save_config(self) -> dict[str, Any]:
        """
        Call fabric config-save action.

        Nexus Dashboard's config-save action is bodyless; the deploy-scope
        selection is applied only to the separate deploy request and is never
        sent to config-save.
        """
        path = self.config_save_path
        response_data = self.nd.request(path, HttpVerbEnum.POST)
        return {
            "path": path,
            "status": self.nd.status,
            "response_data": response_data,
        }

    def deploy_config(self, payload: dict[str, Any], force_show_run: bool = True) -> dict[str, Any]:
        """
        Call fabric deploy action.
        """
        path = self.config_deploy_path(force_show_run=force_show_run)
        response_data = self.nd.request(path, HttpVerbEnum.POST, payload)
        return {
            "path": path,
            "status": self.nd.status,
            "response_data": response_data,
        }

    @staticmethod
    def build_switch_deploy_path(fabric_name: str) -> str:
        """
        Build /switchActions/deploy endpoint path for the given fabric.
        """
        endpoint = EpManageFabricsSwitchActionsDeployPost(fabric_name=fabric_name)
        return endpoint.path

    @property
    def switch_deploy_path(self) -> str:
        return self.build_switch_deploy_path(self.fabric_name)

    def deploy_switches(self, switch_ids: list[str]) -> dict[str, Any]:
        """
        Call switch-scoped deploy action for specific switches.

        Unlike the fabric-level deploy, this targets only the supplied switch
        serial numbers via /switchActions/deploy with a {"switchIds": [...]} body.
        """
        path = self.switch_deploy_path
        payload = {"switchIds": switch_ids}
        response_data = self.nd.request(path, HttpVerbEnum.POST, payload)
        return {
            "path": path,
            "status": self.nd.status,
            "response_data": response_data,
        }


# =========================================================================
# Exceptions
# =========================================================================


class SwitchOperationError(Exception):
    """Raised when a switch operation fails."""


# =========================================================================
# API Response Validation
# =========================================================================


class ApiDataChecker:
    """Detect controller-embedded errors in API response DATA payloads.

    The Nexus Dashboard API signals certain errors by embedding an error
    object inside ``DATA`` as ``{"code": <N>, "message": "<reason>"}`` even
    when the transport-level result is marked successful.  Any payload dict
    that contains a ``"code"`` key is treated as an error; the absence of
    ``"code"`` means the payload is a genuine data body.
    """

    @staticmethod
    def check(
        data: Any,
        context: str,
        log: logging.Logger,
        fail_callback=None,
    ) -> None:
        """Fail or raise if the response DATA contains an embedded error code.

        Args:
            data: Value returned by ``nd.request()`` or extracted from
                  ``response_current["DATA"]``.
            context: Human-readable description of the operation.
            log: Logger instance.
            fail_callback: Optional callable (e.g. ``module.fail_json``) that
                           accepts a ``msg`` keyword argument.  When provided
                           it is called on error instead of raising
                           ``SwitchOperationError``.
        """
        log.debug(f"ApiDataChecker.check: Checking response for context: {context}")
        log.debug(f"ApiDataChecker.check: data type={type(data)}, has 'error'={'error' in data if isinstance(data, dict) else 'N/A'}")

        # Check for error object in response (some APIs return this structure)
        if isinstance(data, dict) and "error" in data:
            error_obj = data.get("error", {})
            log.debug("ApiDataChecker.check: Found error object: %s", mask_log_fields(error_obj, data))
            if isinstance(error_obj, dict) and "code" in error_obj:
                # Extract message from nested structure
                error_msg = error_obj.get("message", "Unknown error")
                if isinstance(error_msg, dict):
                    error_msg = error_msg.get("message") or error_msg.get("status") or str(error_msg)
                msg = f"{context} failed \u2014 controller returned error: " f"{error_msg} (code={error_obj['code']})"
                log.error("%s", mask_log_fields(msg, data))
                if fail_callback is not None:
                    log.debug("ApiDataChecker.check: Calling fail_callback with msg: %s", mask_log_fields(msg, data))
                    fail_callback(msg=msg)
                    return  # Should not reach here
                else:
                    raise SwitchOperationError(msg)

        # Check for code in data payload (embedded error pattern)
        if isinstance(data, dict) and "code" in data:
            error_msg = data.get("message", "Unknown error")
            msg = f"{context} failed \u2014 controller returned error: " f"{error_msg} (code={data['code']})"
            log.error("%s", mask_log_fields(msg, data))
            if fail_callback is not None:
                log.debug("ApiDataChecker.check: Calling fail_callback with msg: %s", mask_log_fields(msg, data))
                fail_callback(msg=msg)
                return  # Should not reach here
            else:
                raise SwitchOperationError(msg)

        log.debug("ApiDataChecker.check: No errors detected in response")
