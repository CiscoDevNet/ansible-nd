# Copyright: (c) 2026, Allen Robel (@arobel) <arobel@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""
# Summary

ND API v1 response validation strategy.

## Description

Implements status code validation and error message extraction for ND API v1
responses (ND 4.2).

This strategy encapsulates the response handling logic previously hardcoded
in ResponseHandler, enabling version-specific behavior to be injected.
"""

# isort: off
# fmt: off
from __future__ import (absolute_import, division, print_function)
from __future__ import annotations
# fmt: on
# isort: on

# pylint: disable=invalid-name

# pylint: enable=invalid-name

from collections.abc import Iterable, Mapping
from typing import Any, Optional, TypeVar

from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum

T = TypeVar("T")

# 4xx codes that are transient for every verb and therefore stay retryable: 408 Request Timeout and 421 Misdirected Request
# (RFC 9110 sections 15.5.9 / 15.5.20), 425 Too Early (RFC 8470 section 5.2), and 429 Too Many Requests (rate limiting).
# ND 4.2.1 documents none of 408/421/425 for any endpoint, so retaining them simply preserves the pre-#502 retry behavior for
# codes ND is not expected to send. RFC 9110 calls for retrying 421 on a *different* connection; connection lifecycle belongs
# to Ansible's persistent httpapi transport (which re-establishes a dropped connection transparently), so the retry rides
# whatever connection that layer provides.
# Cap on errors[] entries appended to a top-level code/message so large validation failures stay readable.
_MAX_NESTED_ERRORS = 20

_TRANSIENT_CLIENT_ERROR_CODES = frozenset({408, 421, 425, 429})

# 4xx codes that are additionally transient for GET. The ND 4.2.1 OpenAPI documents 409 Conflict on safe GETs (manage v1.1.411:
# /links, /links/{linkId}, /logicalLinks, /remoteFabrics, /anomalyRules/postProcessingRules; onemanage documents three more)
# where the conflict is with the resource's *current* state and can clear on its own (e.g. topology reconciliation after a
# switch add), so GET keeps retrying/polling through it. For mutations 409 remains terminal: the documented mutation 409s are
# create/update conflicts (resource already exists), which an identical replay cannot resolve — retrying them would reintroduce
# the full-retry-budget stall that issue #457 removes.
_TRANSIENT_GET_CLIENT_ERROR_CODES = frozenset({409})

# Per-item status literals that mark a failure inside a Multi-Status body. ND sends these
# on HTTP 207 and, for some endpoints, on HTTP 200 as well, so the body is scanned on any
# success code. ND is also inconsistent about the literal across endpoints: "failed" (batch
# interface / switchActions/deploy), "error" (breakout), and "failure" (acl / maintenance_mode).
_MULTISTATUS_FAILURE_STATUSES = frozenset({"failed", "failure", "error"})

# Per-item status literal that marks a successful item in a Multi-Status body.
_MULTISTATUS_SUCCESS_STATUSES = frozenset({"success"})

# DATA envelope keys whose items carry a per-item `status`. Three known shapes:
# - `results`   -> batch interface POST / breakout action
# - `switchIds` -> switchActions/deploy (per-switch outcome)
# - `links`     -> bulk link create (POST /links) and bulk link delete (POST /linkActions/remove),
#                  items {linkId, message, status} with status success|failure. The GET /links list
#                  body rides the same `links` envelope, but its link objects carry no top-level
#                  `status` key, so the literal-gated scan cannot false-positive on queries.
_MULTISTATUS_ITEM_KEYS = ("results", "switchIds", "links")

# Item keys, in priority order, used to label a failing item in an error message.
_MULTISTATUS_ITEM_LABEL_KEYS = ("name", "switchId", "serialNumber", "linkId", "id")

# Item keys, in priority order, carrying the per-item failure detail. ND is not consistent
# across endpoints: `message` (batch interface / switchActions/deploy) and `warningMessage`
# (fabric update-group attach) are both in use.
_MULTISTATUS_ITEM_MESSAGE_KEYS = ("message", "warningMessage", "status")

# The Manage OpenAPI documents HTTP 207 for ``switchActions/deploy`` and defines
# ``switchDeployResponse.switchIds[].status`` as ``configDeploymentStatus``
# (success|failed|notExecuted|completed|started|warning), so ``notExecuted`` is
# a documented outcome for this endpoint. Its ``message`` is unconstrained
# free-form text (described only as "Detail about the status"); ND 4.2.1 and
# 4.3.1 labs report ``No Commands to execute`` for an already-in-sync switch.
# Accept only that exact normalized pair. Every other ``notExecuted`` outcome
# remains a failure, and a controller wording change intentionally fails closed
# until it is verified.
_SWITCH_DEPLOY_PATH_SUFFIX = "/switchactions/deploy"
_SWITCH_DEPLOY_NOOP_STATUS = "notexecuted"
_SWITCH_DEPLOY_NOOP_MESSAGE = "no commands to execute"


def _get_typed_value(mapping: Mapping[str, Any], key: str, expected_type: type[T], default: T) -> T:
    """
    # Summary

    Return `mapping[key]` when it is an instance of `expected_type`, else `default`.

    ## Description

    ND bodies are not schema-guaranteed: a key may be absent, or present with a `null` (or otherwise unexpected) value. `dict.get(key, default)`
    only covers the absent case -- it returns `None` for an explicit `null` -- so callers that go on to index, iterate, or call `len()` need this
    type-checked accessor instead.

    ## Parameters

    - mapping: The dict to read from
    - key: The key to read
    - expected_type: The type the value must be an instance of
    - default: The value returned when the key is absent or the value has the wrong type

    ## Returns

    - The value at `key` when it is an instance of `expected_type`, otherwise `default`

    ## Raises

    None
    """
    value = mapping.get(key)
    return value if isinstance(value, expected_type) else default


def _first_non_empty(mapping: Mapping[str, Any], keys: Iterable[str]) -> str | None:
    """
    # Summary

    Return the first non-empty value in `mapping` among `keys`, as a string.

    ## Description

    Keys are tried in the order given. A key whose value is absent, `None`, or stringifies to an empty (or whitespace-only) string is skipped, so an
    item such as `{"name": "", "switchId": "FDO123"}` labels as `FDO123` rather than as the empty string.

    ## Parameters

    - mapping: The dict to read from
    - keys: Candidate keys, in priority order

    ## Returns

    - The first non-empty value as a string, or None when every candidate key is absent or empty

    ## Raises

    None
    """
    for key in keys:
        value = mapping.get(key)
        if value is None:
            continue
        text = str(value).strip()
        if text:
            return text
    return None


def _multistatus_items_with_status(response: dict, statuses: frozenset[str]) -> list[dict[str, Any]]:
    """
    # Summary

    Return the per-item entries in a Multi-Status body whose `status` is in `statuses`.

    ## Description

    Scans the known ND Multi-Status envelope arrays (`DATA.results[]`, `DATA.switchIds[]`, and `DATA.links[]`) and returns every item whose `status`
    matches one of `statuses` (case-insensitive, whitespace-tolerant). Returns an empty list when `DATA` is not a dict, none of the arrays is
    present, or no item matches.

    ## Parameters

    - response: Response dict with keys RETURN_CODE, MESSAGE, DATA, etc.
    - statuses: The status literals to match (already lowercase)

    ## Returns

    - List of matching item dicts (empty list when none match)

    ## Raises

    None
    """
    matched: list[dict[str, Any]] = []
    data = _get_typed_value(response, "DATA", dict, {})
    for key in _MULTISTATUS_ITEM_KEYS:
        items = _get_typed_value(data, key, list, [])
        matched.extend(item for item in items if isinstance(item, dict) and str(item.get("status") or "").strip().lower() in statuses)
    return matched


def _has_multistatus_items(response: Mapping[str, Any]) -> bool:
    """
    # Summary

    Return whether the response contains recognized Multi-Status items.

    ## Description

    Scan the known ND Multi-Status envelope arrays and return True when at
    least one item is a dictionary. Empty, missing, or malformed envelope
    values do not count as itemized results.

    ## Parameters

    - response: Response dict with keys RETURN_CODE, MESSAGE, DATA, etc.

    ## Returns

    - True when a recognized envelope contains at least one item dict, False otherwise.

    ## Raises

    None
    """
    data = _get_typed_value(response, "DATA", dict, {})
    return any(isinstance(item, dict) for key in _MULTISTATUS_ITEM_KEYS for item in _get_typed_value(data, key, list, []))


def _failed_multistatus_items(response: dict) -> list[dict[str, Any]]:
    """
    # Summary

    Return the per-item entries reporting a failure in a Multi-Status body.

    ## Description

    Thin wrapper around `_multistatus_items_with_status` matching the failure literals in `_MULTISTATUS_FAILURE_STATUSES`
    (`failed`/`failure`/`error`).

    ## Parameters

    - response: Response dict with keys RETURN_CODE, MESSAGE, DATA, etc.

    ## Returns

    - List of failing item dicts (empty list when none fail)

    ## Raises

    None
    """
    return _multistatus_items_with_status(response, _MULTISTATUS_FAILURE_STATUSES)


def _is_benign_switch_deploy_noop(response: Mapping[str, Any], envelope_key: str, item: Mapping[str, Any]) -> bool:
    """
    # Summary

    Return whether a Multi-Status item is the known switch-deploy no-op.

    ## Description

    ND returns HTTP 207 with an identified ``DATA.switchIds[]`` item carrying
    ``status=notExecuted`` and the message ``No Commands to execute`` when
    ``switchActions/deploy`` finds no pending configuration for a switch. Treat
    only that endpoint-, envelope-, identity-, status-, and message-specific
    combination as benign. Query parameters and a trailing slash in
    ``REQUEST_PATH`` are ignored; all comparisons are case/whitespace tolerant.

    ## Parameters

    - response: Full response dict, including ``REQUEST_PATH``.
    - envelope_key: The DATA envelope currently being inspected.
    - item: One per-item result from the envelope.

    ## Returns

    - True only for the recognized, lab-observed switch-deploy no-op, False otherwise.

    ## Raises

    None
    """
    if envelope_key != "switchIds":
        return False

    switch_id = str(item.get("switchId") or "").strip()
    if not switch_id:
        return False

    request_path = str(response.get("REQUEST_PATH") or "").split("?", 1)[0].rstrip("/").lower()
    if not request_path.endswith(_SWITCH_DEPLOY_PATH_SUFFIX):
        return False

    status = str(item.get("status") or "").strip().lower()
    message = " ".join(str(item.get("message") or "").split()).lower()
    return status == _SWITCH_DEPLOY_NOOP_STATUS and message == _SWITCH_DEPLOY_NOOP_MESSAGE


def _is_accepted_multistatus_item(response: Mapping[str, Any], envelope_key: str, item: Mapping[str, Any]) -> bool:
    """
    # Summary

    Return whether a Multi-Status item is an accepted outcome.

    ## Description

    Accept an exact normalized ``success`` status or the narrowly scoped
    ``switchActions/deploy`` no-command outcome recognized by
    ``_is_benign_switch_deploy_noop``. All other outcomes remain untrusted.

    ## Parameters

    - response: Full response dict, including ``REQUEST_PATH``.
    - envelope_key: The DATA envelope currently being inspected.
    - item: One per-item result from the envelope.

    ## Returns

    - True when the item is accepted, False otherwise.

    ## Raises

    None
    """
    status = str(item.get("status") or "").strip().lower()
    return status in _MULTISTATUS_SUCCESS_STATUSES or _is_benign_switch_deploy_noop(response, envelope_key, item)


def _non_success_multistatus_items(response: dict) -> list[dict[str, Any]]:
    """
    # Summary

    Return the per-item entries in a Multi-Status body that are not accepted outcomes.

    ## Description

    Allowlist counterpart to `_failed_multistatus_items`, used for HTTP 207 responses only: on a 207 the per-item `status` vocabulary is unreliable —
    `failed`, `error`, `Failed`, softer literals like `warning`/`notexecuted`, or the key absent entirely (vault:
    `multi-status-207-status-field-inconsistent`; issue #397) — so only an exact `success` (case/whitespace-tolerant) may normally be trusted. The
    sole exception is the endpoint-specific ``switchActions/deploy`` no-op recognized by `_is_benign_switch_deploy_noop`. A missing or empty
    `status` counts as non-success. Scans the same envelope arrays as `_failed_multistatus_items` (`DATA.results[]`, `DATA.switchIds[]`,
    `DATA.links[]`). NOT for plain-200 bodies: ND ships legitimately status-less item arrays on 200 (e.g. the GET /links list envelope), which the
    failure-literal denylist correctly ignores.

    ## Parameters

    - response: Response dict with keys RETURN_CODE, MESSAGE, DATA, etc.

    ## Returns

    - List of item dicts that are neither exact `success` nor the recognized switch-deploy no-op

    ## Raises

    None
    """
    non_success: list[dict[str, Any]] = []
    data = _get_typed_value(response, "DATA", dict, {})
    for key in _MULTISTATUS_ITEM_KEYS:
        items = _get_typed_value(data, key, list, [])
        non_success.extend(item for item in items if isinstance(item, dict) and not _is_accepted_multistatus_item(response, key, item))
    return non_success


class NdV1Strategy:
    """
    # Summary

    Response validation strategy for ND API v1.

    ## Description

    Implements status code validation and error message extraction
    for ND API v1 (ND 4.2+). Satisfies `ResponseValidationStrategy` and the optional `TerminalClientErrorPolicy` capability.

    ## Status Codes

    - Success: 200, 201, 202, 204, 207
    - Not Found: 404 (treated as success for GET)
    - Error: anything not in success codes and not 404

    ## Error Formats Supported

    1. raw_response: Non-JSON response stored in DATA.raw_response
    2. code/message: DATA.code and DATA.message
    3. error: Scalar DATA.error value
    4. messages array: all DATA.messages[].{code, severity, message} joined with "; "
    5. errors array: all DATA.errors[] joined with "; "
    6. Multi-Status per-item failures: DATA.results[]/DATA.switchIds[]/DATA.links[] failing items joined with "; "
    7. Connection failure: No DATA with REQUEST_PATH and MESSAGE
    8. Non-dict DATA: Stringified DATA value
    9. Unknown: Fallback with RETURN_CODE

    ## Raises

    None
    """

    @property
    def success_codes(self) -> set[int]:
        """
        # Summary

        Return v1 success codes.

        ## Returns

        - Set of integers: {200, 201, 202, 204, 207}

        ## Raises

        None
        """
        return {200, 201, 202, 204, 207}

    @property
    def not_found_code(self) -> int:
        """
        # Summary

        Return v1 not found code.

        ## Returns

        - Integer: 404

        ## Raises

        None
        """
        return 404

    def is_success(self, response: dict) -> bool:
        """
        # Summary

        Check if the full response indicates success (v1).

        ## Description

        Returns True only when both conditions hold:

        1. `RETURN_CODE` is in `success_codes`
        2. The response body contains no embedded error indicators

        Embedded error indicators checked:

        - Top-level `ERROR` key is present
        - `DATA.error` key is present
        - A Multi-Status body reports a per-item failure in `DATA.results[]`,
          `DATA.switchIds[]`, or `DATA.links[]` (status `failed`/`failure`/`error`). This is
          checked on any success code, not only 207: ND sends per-item statuses on HTTP 200
          for some endpoints (e.g. the L3Out batch POST).
        - On `RETURN_CODE` 207 specifically, any envelope item whose `status` is not exactly `success` — softer literals like
          `warning`/`notexecuted`, unknown literals, or the `status` key absent entirely — because the 207 per-item status vocabulary is
          unreliable (issue #397; vault: `multi-status-207-status-field-inconsistent`). The one known exception is the exact
          `switchActions/deploy` no-command outcome, which is a successful no-op. Plain-200 bodies keep the failure-literal denylist because ND
          ships legitimately status-less item arrays on 200 (e.g. the GET /links list envelope).

        ## Parameters

        - response: Response dict with keys RETURN_CODE, MESSAGE, DATA, etc.

        ## Returns

        - True if the response is fully successful, False otherwise

        ## Raises

        None
        """
        return_code = response.get("RETURN_CODE", -1)
        if return_code not in self.success_codes:
            return False
        if response.get("ERROR") is not None:
            return False
        data = response.get("DATA")
        if isinstance(data, dict) and data.get("error") is not None:
            return False
        # ND reports per-item outcomes for batch operations in DATA.results[]/DATA.switchIds[]/
        # DATA.links[] items carrying status: success|failed|failure|error. The HTTP status alone does not
        # indicate every item succeeded -- ND sends these bodies on 207 and, for some endpoints,
        # on plain 200 -- so any success-code response with a failing item must not be
        # classified as success. See issue #295.
        # On a 207 specifically, the per-item status vocabulary is unreliable (softer literals,
        # or the key absent entirely), so only an exact `success` and the narrowly recognized
        # switchActions/deploy no-command no-op are trusted there (issue #397; vault:
        # multi-status-207-status-field-inconsistent). Plain-200 bodies keep the failure-literal
        # denylist because ND ships legitimately status-less item arrays on 200.
        if response.get("RETURN_CODE") == 207 and _non_success_multistatus_items(response):
            return False
        if _failed_multistatus_items(response):
            return False
        return True

    @staticmethod
    def _format_multistatus_failure(item: dict[str, Any]) -> str:
        """
        # Summary

        Format a single failing Multi-Status item as `label: message`.

        ## Description

        Labels the item by the first non-empty identifier key (`_MULTISTATUS_ITEM_LABEL_KEYS`) and appends the first non-empty detail key
        (`_MULTISTATUS_ITEM_MESSAGE_KEYS`, which falls back to `status` when no message key is present). Empty and whitespace-only values are skipped
        rather than used, so an item carrying `{"name": ""}` is not labelled with the empty string. When no identifier key is present, only the
        detail is returned; when no detail key is present either, the generic literal `failed` is used.

        ## Parameters

        - item: A per-item dict from `DATA.results[]`, `DATA.switchIds[]`, or `DATA.links[]`

        ## Returns

        - A human-readable `label: message` string (or just the message when unlabeled)

        ## Raises

        None
        """
        label = _first_non_empty(item, _MULTISTATUS_ITEM_LABEL_KEYS)
        detail = _first_non_empty(item, _MULTISTATUS_ITEM_MESSAGE_KEYS) or "failed"
        return f"{label}: {detail}" if label is not None else detail

    def is_not_found(self, return_code: int) -> bool:
        """
        # Summary

        Check if return code indicates not found (v1).

        ## Parameters

        - return_code: HTTP status code to check

        ## Returns

        - True if code matches not_found_code, False otherwise

        ## Raises

        None
        """
        return return_code == self.not_found_code

    def is_terminal_client_error(self, return_code: int, verb: HttpVerbEnum) -> bool:
        """
        # Summary

        Check whether `return_code` is a 4xx client error that is terminal (not retryable) for `verb` (v1).

        ## Description

        A 4xx response proves the request reached the application and was rejected, so replaying the identical request is deterministic and the
        failure is terminal — except for the transient codes below, which stay retryable (see issue #457):

        - For every verb: 408 Request Timeout and 421 Misdirected Request (RFC 9110), 425 Too Early (RFC 8470), and 429 Too Many Requests.
        - For GET only: 409 Conflict, which the ND 4.2.1 OpenAPI documents on safe GETs where the conflict is with the resource's current state and
          can clear on its own (GET retries also serve eventual-consistency polling). For mutations 409 is a deterministic create/update conflict
          and stays terminal.

        Non-4xx codes always return False; this method classifies only client errors, leaving success and 5xx policy to the caller.

        ## Parameters

        - return_code: HTTP status code to check
        - verb: The HTTP verb of the request the response answers

        ## Returns

        - True if the code is a 4xx client error that is terminal for `verb`, False otherwise

        ## Raises

        None
        """
        if not isinstance(return_code, int) or not 400 <= return_code <= 499:
            return False
        if return_code in _TRANSIENT_CLIENT_ERROR_CODES:
            return False
        if verb == HttpVerbEnum.GET and return_code in _TRANSIENT_GET_CLIENT_ERROR_CODES:
            return False
        return True

    def is_changed(self, response: dict) -> bool:
        """
        # Summary

        Check if a successful mutation request actually changed state (v1).

        ## Description

        ND API v1 may include a `modified` response header (forwarded by the HttpAPI
        plugin as a lowercase key in the response dict) with string values `"true"` or
        `"false"`. When present, this header is the authoritative signal for whether
        the operation mutated any state on the controller.

        When the header is absent and an HTTP 207 response contains recognized
        per-item results, the method returns True only if at least one item has
        an exact normalized `success` status. An accepted no-op item does not
        represent a mutation. Other responses retain the historical True
        fallback for verbs (DELETE, POST, PUT) where ND does not send the header.

        ## Parameters

        - response: Response dict with keys RETURN_CODE, MESSAGE, DATA, and any HTTP
          response headers (lowercased) forwarded by the HttpAPI plugin.

        ## Returns

        - The `modified` header value when present (`"false"` means False)
        - For itemized HTTP 207 responses without that header, True only when at least one item reports exact `success`
        - True for all other successful mutations

        ## Raises

        None
        """
        modified = response.get("modified")
        if modified is not None:
            return str(modified).lower() != "false"
        if response.get("RETURN_CODE") == 207 and _has_multistatus_items(response):
            return len(_multistatus_items_with_status(response, _MULTISTATUS_SUCCESS_STATUSES)) > 0
        return True

    def is_changed_on_failure(self, response: dict) -> bool:
        """
        # Summary

        Report whether a failed mutation nevertheless changed controller state.

        ## Description

        Called for POST/PUT/DELETE responses after `is_success` has returned `False`. A Multi-Status body can mix successful and failed per-item
        outcomes, so an aggregate failure does not imply nothing changed. The `modified` response header, when present and parseable, is
        authoritative (mirroring `is_changed`); otherwise any per-item `status` of `success` in the recognized envelope arrays (`DATA.results[]`,
        `DATA.switchIds[]`, `DATA.links[]`) reports `True`. Non-itemized failures (e.g. `DATA.error` on a 200) report `False`, preserving the
        conservative historical default.

        ## Parameters

        - response: Response dict with keys RETURN_CODE, MESSAGE, DATA, and any HTTP response headers (lowercased) forwarded by the HttpAPI plugin.

        ## Returns

        - True if the `modified` header is `"true"`, or (header absent or unparseable) at least one per-item status is `success`
        - False if the `modified` header is `"false"`, or no per-item status is `success`

        ## Raises

        None
        """
        modified = str(response.get("modified") or "").strip().lower()
        if modified == "true":
            return True
        if modified == "false":
            return False
        return len(_multistatus_items_with_status(response, _MULTISTATUS_SUCCESS_STATUSES)) > 0

    def extract_error_message(self, response: dict) -> Optional[str]:
        """
        # Summary

        Extract error message from v1 response DATA.

        ## Description

        Handles multiple ND API v1 error formats in priority order:

        1. Connection failure (no DATA)
        2. Non-JSON response (raw_response in DATA)
        3. code/message dict
        4. Scalar error key (DATA.error)
        5. messages array with code/severity/message (all items joined)
        6. errors array (all items joined)
        7. Multi-Status per-item failures (results[]/switchIds[]/links[], all joined)
        8. Unknown dict format
        9. Non-dict DATA

        ## Parameters

        - response: Response dict with keys RETURN_CODE, MESSAGE, DATA, REQUEST_PATH

        ## Returns

        - Error message string if found, None otherwise

        ## Raises

        None - returns None gracefully if error message cannot be extracted
        """
        msg: Optional[str] = None

        response_data = response.get("DATA") if response else None
        return_code = response.get("RETURN_CODE", -1) if response else -1

        # No response data - connection failure
        if response_data is None:
            request_path = response.get("REQUEST_PATH", "unknown") if response else "unknown"
            message = response.get("MESSAGE", "Unknown error") if response else "Unknown error"
            msg = f"Connection failed for {request_path}. {message}"
        # Dict response data - check various ND error formats
        elif isinstance(response_data, dict):
            msg = self._extract_dict_error_message(response_data, response, return_code)
        # Non-dict response data
        else:
            msg = f"ND Error: {response_data}"

        return msg

    @staticmethod
    def _format_nested_errors(errors: list) -> str:
        """
        # Summary

        Format the entries of an `errors[]` array that accompanies a top-level `code`/`message`.

        ## Description

        Dict entries are rendered as `field: description` when those keys are present, otherwise as `str()`.
        Null and blank string entries are ignored. At most `_MAX_NESTED_ERRORS`
        remaining entries are shown, followed by a count of the omitted ones.

        ## Returns

        - The joined detail string, or an empty string when there are no entries
        """
        errors = [entry for entry in errors if entry is not None and (not isinstance(entry, str) or entry.strip())]
        parts = []
        for entry in errors[:_MAX_NESTED_ERRORS]:
            if isinstance(entry, dict):
                field = next((entry[k] for k in ("field", "path", "name") if entry.get(k) not in (None, "")), None)
                text = next((entry[k] for k in ("description", "message", "reason", "detail") if entry.get(k) not in (None, "")), None)
                if field is not None and text is not None:
                    parts.append(f"{field}: {text}")
                elif text is not None:
                    parts.append(str(text))
                else:
                    parts.append(str(entry))
            else:
                parts.append(str(entry))
        omitted = len(errors) - _MAX_NESTED_ERRORS
        if omitted > 0:
            parts.append(f"... and {omitted} more")
        return "; ".join(parts)

    def _extract_dict_error_message(self, data_dict: dict[str, Any], response: dict, return_code: int) -> str:
        """
        # Summary

        Extract an error message from a dict `DATA` body across the known ND v1 formats.

        ## Description

        Checks, in priority order: `raw_response`, `code`/`message`, the scalar `error` key, the `messages[]` array, the `errors[]` array, and
        Multi-Status per-item failures (`results[]`/`switchIds[]`/`links[]`). Falls back to a generic status message when no specific format matches.

        The `messages` and `errors` arrays are read through `_get_typed_value` because ND may send either key with an explicit `null` value, which a
        bare `data_dict[key]` would iterate (or `len()`) into a `TypeError` on the very path that reports an error to the user.

        ## Parameters

        - data_dict: The response `DATA` dict
        - response: The full response dict (needed to scan Multi-Status envelopes)
        - return_code: The response `RETURN_CODE`, used in the fallback message

        ## Returns

        - A human-readable error message string (never None)

        ## Raises

        None
        """
        msg: Optional[str] = None
        # Raw response (non-JSON)
        if "raw_response" in data_dict:
            msg = "ND Error: Response could not be parsed as JSON"
        # code/message format
        elif "code" in data_dict and "message" in data_dict:
            msg = f"ND Error {data_dict['code']}: {data_dict['message']}"
            # ND can send a generic top-level message together with per-field detail in errors[]; keep the detail.
            detail = self._format_nested_errors(_get_typed_value(data_dict, "errors", list, []))
            if detail:
                msg = f"{msg}: {detail}"

        # Scalar error key. `is_success()` already classifies a response carrying DATA.error as a
        # failure; without this branch the error ND actually sent is dropped and the user is shown
        # only the generic "Request failed with status <code>" fallback below.
        if msg is None and data_dict.get("error") is not None:
            msg = f"ND Error: {data_dict['error']}"

        # messages array format
        if msg is None:
            parts = []
            for m in _get_typed_value(data_dict, "messages", list, []):
                if isinstance(m, dict) and all(k in m for k in ("code", "severity", "message")):
                    parts.append(f"ND Error {m['code']} ({m['severity']}): {m['message']}")
            if parts:
                msg = "; ".join(parts)

        # errors array format
        if msg is None:
            errors = _get_typed_value(data_dict, "errors", list, [])
            if errors:
                msg = f"ND Error: {'; '.join(str(e) for e in errors)}"

        # Multi-Status per-item failures (results[]/switchIds[]/links[]). Mirrors is_success:
        # on a 207 every item other than exact success or the narrowly recognized switch-deploy
        # no-op is reported (including status-less items), so the message names the item ND
        # rejected rather than falling through to the generic fallback.
        if msg is None:
            failed_items = _non_success_multistatus_items(response) if return_code == 207 else _failed_multistatus_items(response)
            if failed_items:
                parts = [self._format_multistatus_failure(item) for item in failed_items]
                msg = f"ND Error: {'; '.join(parts)}"

        # Unknown dict format - fallback
        if msg is None:
            msg = f"ND Error: Request failed with status {return_code}"
        return msg
