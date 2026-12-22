# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Utility helpers for nd_manage_switches: exceptions, fabric operations,
payload construction, credential grouping, bootstrap queries, and
multi-phase switch wait utilities.
"""

# pylint: disable=too-many-instance-attributes,too-many-arguments,too-many-locals

from __future__ import annotations

import logging
import time
from copy import deepcopy
from typing import Any
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

from ansible_collections.cisco.nd.plugins.module_utils.common.exceptions import (
    NDModuleError,
)
from ansible_collections.cisco.nd.plugins.module_utils.common.secrets import mask_log_fields
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics import (
    EpManageFabricConfigDeployPost,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics_actions import (
    EpManageFabricsActionsConfigSavePost,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics_bootstrap import (
    EpManageFabricsBootstrapGet,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics_inventory import (
    EpManageFabricsInventoryDiscoverGet,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics_switches import (
    EpManageFabricsSwitchesGet,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics_switchactions import (
    EpManageFabricsSwitchActionsDeployPost,
    EpManageFabricsSwitchActionsRediscoverPost,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_switches.enums import (
    DiscoveryStatus,
    ShallowDiscoveryStatus,
    SystemMode,
)
from ansible_collections.cisco.nd.plugins.module_utils.fabric_details_cache import FabricDetailsCache

_REQUEST_ERRORS = (NDModuleError, RuntimeError, TypeError, ValueError, AttributeError)
_BOOTSTRAP_MAX_PAGES = 1000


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
        secret_sources: Any = None,
    ) -> None:
        """
        # Summary

        Fail or raise if the response DATA contains an embedded error code.

        ## Parameters

        - `data`: Value returned by ``nd.request()`` or extracted from
                  ``response_current["DATA"]``.
        - `context`: Human-readable description of the operation.
        - `log`: Logger instance.
        - `fail_callback`: Optional callable (e.g. ``module.fail_json``) that
                           accepts a ``msg`` keyword argument.  When provided
                           it is called on error instead of raising
                           ``SwitchOperationError``.
        - `secret_sources`: Additional structured input used to identify values
                            that must be masked in log messages.

        ## Raises

        - `SwitchOperationError`: Raised when the payload contains a controller
            error and no fail callback is supplied.
        """
        log.debug(f"ApiDataChecker.check: Checking response for context: {context}")
        log.debug(f"ApiDataChecker.check: data type={type(data)}, has 'error'={'error' in data if isinstance(data, dict) else 'N/A'}")

        # Check for error object in response (some APIs return this structure)
        if isinstance(data, dict) and "error" in data:
            error_obj = data.get("error", {})
            log.debug("ApiDataChecker.check: Found error object: %s", mask_log_fields(error_obj, data, secret_sources))
            if isinstance(error_obj, dict) and "code" in error_obj:
                # Extract message from nested structure
                error_msg = error_obj.get("message", "Unknown error")
                if isinstance(error_msg, dict):
                    error_msg = error_msg.get("message") or error_msg.get("status") or str(error_msg)
                msg = f"{context} failed — controller returned error: " f"{error_msg} (code={error_obj['code']})"
                msg = mask_log_fields(msg, data, secret_sources)
                log.error("%s", msg)
                if fail_callback is not None:
                    log.debug("ApiDataChecker.check: Calling fail_callback with msg: %s", msg)
                    fail_callback(msg=msg)
                    return
                raise SwitchOperationError(msg)

        # Check for code in data payload (embedded error pattern)
        if isinstance(data, dict) and "code" in data:
            error_msg = data.get("message", "Unknown error")
            msg = f"{context} failed — controller returned error: " f"{error_msg} (code={data['code']})"
            msg = mask_log_fields(msg, data, secret_sources)
            log.error("%s", msg)
            if fail_callback is not None:
                log.debug("ApiDataChecker.check: Calling fail_callback with msg: %s", msg)
                fail_callback(msg=msg)
                return
            raise SwitchOperationError(msg)

        log.debug("ApiDataChecker.check: No errors detected in response")


# =========================================================================
# Fabric Utilities
# =========================================================================


class SwitchFabricUtils:
    """Switch-specific fabric-level save and deploy operations."""

    def __init__(
        self,
        nd_module,
        fabric: str,
        logger: logging.Logger | None = None,
    ):
        """Initialize SwitchFabricUtils.

        ## Parameters

        - `nd_module`: NDModule or NDNetworkResourceModule instance.
        - `fabric`: Fabric name.
        - `logger`: Optional logger; defaults to ``nd.SwitchFabricUtils``.
        """
        self.nd = nd_module
        self.fabric = fabric
        self.log = logger or logging.getLogger("nd.SwitchFabricUtils")

        # Pre-configure endpoints
        self.ep_config_save = EpManageFabricsActionsConfigSavePost()
        self.ep_config_save.fabric_name = fabric

        self.ep_config_deploy = EpManageFabricConfigDeployPost()
        self.ep_config_deploy.fabric_name = fabric

        self.ep_switch_deploy = EpManageFabricsSwitchActionsDeployPost()
        self.ep_switch_deploy.fabric_name = fabric

    # -----------------------------------------------------------------
    # Public API
    # -----------------------------------------------------------------

    def save_config(
        self,
        max_retries: int = 3,
        retry_delay: int = 600,
    ) -> dict[str, Any]:
        """
        # Summary

        Save (recalculate) fabric configuration.

        Retries up to ``max_retries`` times with ``retry_delay`` seconds
        between attempts.

        ## Parameters

        - `max_retries`: Maximum number of attempts (default ``3``).
        - `retry_delay`: Seconds to wait between failed attempts
                          (default ``600``).

        ## Returns

        - API response dict from the first successful attempt.

        ## Raises

        - `SwitchOperationError`: If all attempts fail.
        """
        last_error: Exception = SwitchOperationError(f"Config save produced no attempts for fabric {self.fabric}")
        for attempt in range(1, max_retries + 1):
            try:
                response = self._request_endpoint(self.ep_config_save, action="Config save")
                self.log.info(
                    "Config save succeeded on attempt %s/%s for fabric %s",
                    attempt,
                    max_retries,
                    self.fabric,
                )
                return response
            except SwitchOperationError as exc:
                last_error = exc
                self.log.warning(
                    "Config save attempt %s/%s failed for fabric %s: %s",
                    attempt,
                    max_retries,
                    self.fabric,
                    mask_log_fields(str(exc), self.nd.module.params),
                )
                if attempt < max_retries:
                    self.log.info(
                        "Retrying config save in %ss (attempt %s/%s)",
                        retry_delay,
                        attempt + 1,
                        max_retries,
                    )
                    time.sleep(retry_delay)
        raise SwitchOperationError(f"Config save failed after {max_retries} attempt(s) " f"for fabric {self.fabric}: {last_error}")

    def deploy_config(self) -> dict[str, Any]:
        """Deploy pending configuration to all switches in the fabric.

        The ``configDeploy`` endpoint requires no request body; it deploys
        all pending changes for the fabric.

        ## Returns

        - API response dict.

        ## Raises

        - `SwitchOperationError`: If the deploy request fails.
        """
        return self._request_endpoint(self.ep_config_deploy, action="Config deploy")

    def deploy_switches(self, serial_numbers: list[str]) -> dict[str, Any]:
        """
        # Summary

        Deploy pending configuration for specific switches only.

        Uses the switch-level deploy endpoint which targets only the supplied
        switches rather than all pending changes for the entire fabric.

        ## Parameters

        - `serial_numbers`: Switch serial numbers (identifiers) to deploy.

        ## Returns

        - API response dict.

        ## Raises

        - `SwitchOperationError`: If the deploy request fails.
        """
        self.log.info(
            "Switch-level deploy for %s switch(es) in fabric: %s",
            len(serial_numbers),
            self.fabric,
        )
        try:
            response = self.nd.request(
                self.ep_switch_deploy.path,
                verb=self.ep_switch_deploy.verb,
                data={"switchIds": serial_numbers},
            )
            ApiDataChecker.check(response, f"Switch-level deploy for fabric '{self.fabric}'", self.log, secret_sources=self.nd.module.params)
            self.log.info("Switch-level deploy completed for fabric: %s", self.fabric)
            return response
        except SwitchOperationError:
            raise
        except Exception as e:
            detail = mask_log_fields(str(e), self.nd.module.params, getattr(e, "response_payload", None))
            self.log.error("Switch-level deploy failed for fabric %s: %s", self.fabric, detail)
            raise SwitchOperationError(f"Switch-level deploy failed for fabric {self.fabric}: {detail}") from e

    # -----------------------------------------------------------------
    # Internal helpers
    # -----------------------------------------------------------------

    def _request_endpoint(self, endpoint, action: str = "Request") -> dict[str, Any]:
        """
        # Summary

        Execute a request against a pre-configured endpoint.

        ## Parameters

        - `endpoint`: Endpoint object with ``.path`` and ``.verb``.
        - `action`: Human-readable label for log messages.

        ## Returns

        - API response dict.

        ## Raises

        - `SwitchOperationError`: On any request failure.
        """
        self.log.info("%s for fabric: %s", action, self.fabric)
        try:
            response = self.nd.request(endpoint.path, verb=endpoint.verb)
            ApiDataChecker.check(response, f"{action} for fabric '{self.fabric}'", self.log, secret_sources=self.nd.module.params)
            self.log.info("%s completed for fabric: %s", action, self.fabric)
            return response
        except SwitchOperationError:
            raise
        except Exception as e:
            detail = mask_log_fields(str(e), self.nd.module.params, getattr(e, "response_payload", None))
            self.log.error("%s failed for fabric %s: %s", action, self.fabric, detail)
            raise SwitchOperationError(f"{action} failed for fabric {self.fabric}: {detail}") from e


# =========================================================================
# Payload Utilities
# =========================================================================


def mask_password(payload: dict[str, Any]) -> dict[str, Any]:
    """Return a deep copy of *payload* with password fields masked.

    Useful for safe logging of API payloads that contain credentials.

    ## Parameters

    - `payload`: API payload dict (may contain ``password`` keys).

    ## Returns

    - Copy with password values replaced by ``"********"``.
    """
    masked = deepcopy(payload)

    def redact(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if isinstance(key, str) and key.lower().endswith("password"):
                    value[key] = "********"
                else:
                    redact(item)
        elif isinstance(value, list):
            for item in value:
                redact(item)

    redact(masked)
    return masked


class PayloadUtils:
    """Stateless helper for building ND Switch Resource API request payloads."""

    def __init__(self, logger: logging.Logger | None = None):
        """Initialize PayloadUtils.

        ## Parameters

        - `logger`: Optional logger; defaults to ``nd.PayloadUtils``.
        """
        self.log = logger or logging.getLogger("nd.PayloadUtils")

    def build_credentials_payload(
        self,
        serial_numbers: list[str],
        username: str,
        password: str,
    ) -> dict[str, Any]:
        """Build payload for saving switch credentials.

        ## Parameters

        - `serial_numbers`: Switch serial numbers.
        - `username`: Switch username.
        - `password`: Switch password.

        ## Returns

        - Credentials API payload dict.
        """
        return {
            "switchIds": serial_numbers,
            "username": username,
            "password": password,
        }

    def build_switch_ids_payload(
        self,
        serial_numbers: list[str],
    ) -> dict[str, Any]:
        """Build payload with switch IDs for remove / batch operations.

        ## Parameters

        - `serial_numbers`: Switch serial numbers.

        ## Returns

            ``{"switchIds": [...]}`` payload dict.
        -"""
        return {"switchIds": serial_numbers}


# =========================================================================
# Switch Helpers
# =========================================================================


def get_switch_field(
    switch,
    field_names: list[str],
) -> Any | None:
    """Extract a field value from a switch config, trying multiple names.

    Supports Pydantic models and plain dicts with both snake_case and
    camelCase key lookups.

    ## Parameters

    - `switch`: Switch model or dict to extract from.
    - `field_names`: Candidate field names to try, in priority order.

    ## Returns

    - First non-``None`` value found, or ``None``.
    """
    for name in field_names:
        if hasattr(switch, name):
            value = getattr(switch, name)
            if value is not None:
                return value
        elif isinstance(switch, dict):
            if name in switch and switch[name] is not None:
                return switch[name]
            # Try camelCase variant
            camel = "".join(word.capitalize() if i > 0 else word for i, word in enumerate(name.split("_")))
            if camel in switch and switch[camel] is not None:
                return switch[camel]
    return None


def determine_operation_type(switch) -> str:
    """Determine the operation type from switch configuration.

    ## Parameters

    - `switch`: A ``SwitchConfigModel``, ``SwitchDiscoveryModel``,
            or raw dict.

    ## Returns

        ``'normal'``, ``'poap'``, or ``'rma'``.
    -"""
    # Pydantic model with .operation_type attribute
    if hasattr(switch, "operation_type"):
        return switch.operation_type

    if isinstance(switch, dict):
        if "poap" in switch or "bootstrap" in switch:
            return "poap"
        if "rma" in switch or "old_serial" in switch or "oldSerial" in switch:
            return "rma"

    return "normal"


def group_switches_by_credentials(
    switches,
    log: logging.Logger,
) -> dict[tuple, list]:
    """Group switches by shared credentials for bulk API operations.

    ## Parameters

    - `switches`: Validated ``SwitchConfigModel`` instances.
    - `log`: Logger.

    ## Returns

    - Dict mapping a ``(username, password_hash, auth_proto,
        platform_type, preserve_config)`` tuple to the list of switches
        sharing those credentials.
    """
    groups: dict[tuple, list] = {}

    for switch in switches:
        password_hash = hash(switch.password)
        group_key = (
            switch.username,
            password_hash,
            switch.auth_proto,
            switch.platform_type,
            switch.preserve_config,
        )
        groups.setdefault(group_key, []).append(switch)

    log.info("Grouped %s switches into %s credential group(s)", len(switches), len(groups))

    for idx, (key, group_switches) in enumerate(groups.items(), 1):
        username, _pw_hash, auth_proto, platform_type, preserve_config = key
        auth_value = auth_proto.value if hasattr(auth_proto, "value") else str(auth_proto)
        platform_value = platform_type.value if hasattr(platform_type, "value") else str(platform_type)
        log.debug(
            "Group %s: %s switches with username=%s, auth=%s, platform=%s, preserve_config=%s",
            idx,
            len(group_switches),
            username,
            auth_value,
            platform_value,
            preserve_config,
        )

    return groups


def group_switches_by_add_credentials(
    switches,
    log: logging.Logger,
) -> dict[tuple, list]:
    """Split bulk-add groups only when their add payloads differ."""
    groups: dict[tuple, list] = {}
    for base_key, grouped_switches in group_switches_by_credentials(switches, log).items():
        for switch in grouped_switches:
            groups.setdefault(base_key + (switch.use_credential_for_write,), []).append(switch)

    log.info("Grouped %s switches into %s bulk-add group(s)", len(switches), len(groups))
    return groups


# =========================================================================
# Bootstrap Utilities
# =========================================================================


def _bootstrap_page(result: Any, log: logging.Logger, secret_sources: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Validate a wrapped or legacy bare bootstrap page without inferring absence."""
    if isinstance(result, list):
        page, meta = result, {}
    elif isinstance(result, dict):
        ApiDataChecker.check(result, "Bootstrap observation", log, secret_sources=secret_sources)
        page = result.get("switches")
        meta = result.get("meta", result.get("metadata", {}))
        if "meta" in result and "metadata" in result and result["meta"] != result["metadata"]:
            raise SwitchOperationError("Bootstrap observation contains conflicting pagination metadata.")
    else:
        raise SwitchOperationError("Bootstrap observation must contain a switches list.")
    if not isinstance(page, list) or any(not isinstance(row, dict) for row in page):
        raise SwitchOperationError("Bootstrap observation must contain a valid switches list.")
    if not isinstance(meta, dict):
        raise SwitchOperationError("Bootstrap observation pagination metadata must be an object.")
    return page, meta


def _bootstrap_next_cursor(link: str, base_path: str, next_offset: int, page_size: int) -> tuple[int, int]:
    """Use only a validated same-fabric cursor, never a response-provided origin."""
    try:
        if any(ord(character) < 32 for character in link):
            raise ValueError("control character")
        parts = urlsplit(urljoin(base_path, link))
        if parts.netloc:
            _unused_port = parts.port  # Validate authority syntax without requesting that authority.
        if (
            parts.scheme not in ("", "http", "https")
            or bool(parts.scheme) != bool(parts.netloc)
            or (parts.netloc and not parts.hostname)
            or parts.username is not None
            or parts.password is not None
            or parts.fragment
            or unquote(parts.path) != unquote(base_path)
        ):
            raise ValueError("scope")
        pairs = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=True)
        query = dict(pairs)
        if len(query) != len(pairs) or not set(query) <= {"offset", "max"} or "offset" not in query:
            raise ValueError("parameters")
        if any(not value or any(character not in "0123456789" for character in value) for value in query.values()):
            raise ValueError("integer")
        offset = int(query["offset"])
        maximum = int(query.get("max", page_size))
        if offset != next_offset or maximum <= 0:
            raise ValueError("progress")
    except (TypeError, ValueError) as error:
        raise SwitchOperationError("Bootstrap next-page link has an invalid scope or non-progressing cursor.") from error
    return offset, min(maximum, 500)


def query_bootstrap_switches(
    nd,
    fabric: str,
    log: logging.Logger,
) -> list[dict[str, Any]]:
    """Read a complete bootstrap (POAP / PnP) snapshot before membership decisions.

    ## Parameters

    - `nd`: NDModule instance (REST client).
    - `fabric`: Fabric name.
    - `log`: Logger.

    ## Returns

    - List of raw switch dicts from the bootstrap API.

    Count metadata must remain consistent across pages. Links contribute only
    validated same-fabric cursors; all requests are rebuilt from the endpoint,
    including when ND supplies an absolute next link. Without metadata, short
    pages are complete and a full requested page is followed to exhaustion.

    ## Raises

    - `SwitchOperationError`: An incomplete, malformed or changing observation
      cannot establish that a requested bootstrap serial is absent.
    """
    log.debug("ENTER: query_bootstrap_switches()")
    endpoint = EpManageFabricsBootstrapGet()
    endpoint.fabric_name = fabric
    base_path = endpoint.path
    switches, serials = [], set()
    offset, page_size, expected_total = 0, 500, None
    for _page_number in range(_BOOTSTRAP_MAX_PAGES):
        endpoint.endpoint_params.offset = offset
        endpoint.endpoint_params.max = page_size
        try:
            result = nd.request(path=endpoint.path, verb=endpoint.verb)
        except _REQUEST_ERRORS as error:
            detail = mask_log_fields(str(error), nd.module.params, getattr(error, "response_payload", None))
            raise SwitchOperationError(f"Failed to query bootstrap switches for fabric '{fabric}': {detail}") from error
        page, meta = _bootstrap_page(result, log, nd.module.params)
        links = meta.get("links", {})
        if not isinstance(links, dict):
            raise SwitchOperationError("Bootstrap pagination links must be an object.")
        next_link = links.get("next")
        if "next" in links and not isinstance(next_link, str):
            raise SwitchOperationError("Bootstrap next-page link must be a string.")
        received = offset + len(page)
        if "counts" in meta:
            counts = meta["counts"]
            # Exact JSON counts must reject booleans and coerced integer values.
            if not isinstance(counts, dict) or any(
                type(counts.get(key)) is not int or counts[key] < 0 for key in ("total", "remaining")  # pylint: disable=unidiomatic-typecheck
            ):
                raise SwitchOperationError("Bootstrap pagination counts require non-negative integer total and remaining values.")
            total, remaining = counts["total"], counts["remaining"]
            if total != received + remaining or expected_total is not None and total != expected_total:
                raise SwitchOperationError("Bootstrap pagination counts are inconsistent or changed during observation.")
            expected_total = total
        if expected_total is not None and received > expected_total:
            raise SwitchOperationError("Bootstrap pagination exceeds the observed total.")
        for row in page:
            serial = row.get("serialNumber", row.get("serial_number"))
            if not isinstance(serial, str) or not serial or serial != serial.strip() or serial in serials:
                raise SwitchOperationError("Bootstrap pagination contains a missing or repeated serial identity.")
            serials.add(serial)
        switches.extend(page)
        more = received < expected_total if expected_total is not None else bool(next_link) or len(page) >= page_size
        if next_link and expected_total is not None and not more:
            raise SwitchOperationError("Bootstrap next-page link contradicts complete pagination counts.")
        if not more:
            log.info("Bootstrap API returned %s switch(es) in POAP loop", len(switches))
            log.debug("EXIT: query_bootstrap_switches()")
            return switches
        if not page:
            raise SwitchOperationError("Bootstrap pagination made no progress before the observed scope was complete.")
        offset = received
        if next_link:
            offset, page_size = _bootstrap_next_cursor(next_link, base_path, offset, page_size)
    raise SwitchOperationError("Bootstrap pagination did not complete within its page budget.")


def build_bootstrap_index(
    bootstrap_switches: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Build a serial-number-keyed index from bootstrap API data.

    ## Parameters

    - `bootstrap_switches`: Raw switch dicts from the bootstrap API.

    ## Returns

    - Dict mapping ``serial_number`` -> switch dict.
    """
    return {sw.get("serialNumber", sw.get("serial_number", "")): sw for sw in bootstrap_switches}


def build_poap_data_block(poap_cfg) -> dict[str, Any] | None:
    """Build optional data block for bootstrap and pre-provision models.

    ## Parameters

    - `poap_cfg`: ``POAPConfigModel`` from the user playbook.

    ## Returns

    - Data block dict, or ``None`` if no ``config_data`` is present.
    """
    if not poap_cfg.config_data:
        return None
    data_block: dict[str, Any] = {}
    gateway = poap_cfg.config_data.gateway
    if gateway:
        data_block["gatewayIpMask"] = gateway
    if poap_cfg.config_data.models:
        data_block["models"] = poap_cfg.config_data.models
    breakout = getattr(poap_cfg.config_data, "breakout", None)
    if breakout:
        data_block["breakout"] = breakout
    return data_block or None


# =========================================================================
# Switch Wait Utilities
# =========================================================================


class SwitchWaitUtils:
    """Multi-phase wait utilities for switch lifecycle operations.

    Polls the fabric switches API until target switches reach a manageable state,
    handling migration mode, greenfield shortcuts, per-switch post-add readiness,
    and rediscovery.
    """

    # Default wait parameters
    DEFAULT_MAX_ATTEMPTS: int = 300
    DEFAULT_WAIT_INTERVAL: int = 10  # seconds

    # Status values indicating the switch is ready
    MANAGEABLE_STATUSES = frozenset({DiscoveryStatus.OK.value, ShallowDiscoveryStatus.MANAGEABLE.value})
    READY_SYSTEM_MODES = frozenset({SystemMode.NORMAL.value.lower(), SystemMode.NOT_APPLICABLE.value.lower()})

    # Status values indicating an operation is still in progress
    IN_PROGRESS_STATUSES = frozenset(
        {
            "inProgress",
            "migration",
            "discovering",
            "rediscovering",
        }
    )

    # Status values indicating failure
    FAILED_STATUSES = frozenset(
        {
            "failed",
            "unreachable",
            "authenticationFailed",
            "timeout",
            "discoveryTimeout",
            "notReacheable",  # Note: typo matches the API spec
            "notAuthorized",
            "unknownUserPassword",
            "connectionError",
            "sshSessionError",
        }
    )

    # Sleep multipliers for each phase
    _MIGRATION_SLEEP_FACTOR: float = 2.0
    _REDISCOVERY_SLEEP_FACTOR: float = 3.5

    def __init__(
        self,
        nd_module,
        fabric: str,
        logger: logging.Logger | None = None,
        *,
        max_attempts: int | None = None,
        wait_interval: int | None = None,
        fabric_details_cache: FabricDetailsCache | None = None,
    ):
        """Initialize SwitchWaitUtils.

        ## Parameters

        - `nd_module`: Parent module instance (must expose ``.nd``).
        - `fabric`: Fabric name.
        - `logger`: Optional logger; defaults to ``nd.SwitchWaitUtils``.
        - `max_attempts`: Max polling iterations (default ``300``).
        - `wait_interval`: Override interval in seconds (default ``5``).
        - `fabric_details_cache`: Optional ``FabricDetailsCache`` instance for fabric
          details queries. Created internally if not provided.
        """
        self.nd = nd_module.nd
        self.fabric = fabric
        self.log = logger or logging.getLogger("nd.SwitchWaitUtils")
        self.max_attempts = max_attempts or self.DEFAULT_MAX_ATTEMPTS
        self.wait_interval = wait_interval or self.DEFAULT_WAIT_INTERVAL
        self.fabric_details_cache = fabric_details_cache or FabricDetailsCache(self.nd._get_rest_send(), fabric)  # pylint: disable=protected-access

        # Pre-configure endpoints
        self.ep_switches_get = EpManageFabricsSwitchesGet()
        self.ep_switches_get.fabric_name = fabric

        self.ep_inventory_discover = EpManageFabricsInventoryDiscoverGet()
        self.ep_inventory_discover.fabric_name = fabric

        self.ep_rediscover = EpManageFabricsSwitchActionsRediscoverPost()
        self.ep_rediscover.fabric_name = fabric

    # =====================================================================
    # Public API – Wait Methods
    # =====================================================================

    def wait_for_switch_manageable(
        self,
        serial_numbers: list[str],
        skip_greenfield_check: bool = False,
    ) -> bool:
        """Wait for switches to exit migration mode and become manageable.

        Runs a multi-phase poll: migration-mode exit, normal-mode entry,
        greenfield shortcut, unreachable detection, and final rediscovery to
        ok status.

        ## Parameters

        - `serial_numbers`: Switch serial numbers to monitor.
        - `skip_greenfield_check`: Set to ``True`` to bypass the greenfield
                debug flag shortcut (required for POAP bootstrap where
                the device always reboots).

        ## Returns

            ``True`` if all switches are manageable, ``False`` on timeout.
        -"""
        self.log.info("Waiting for switches to become manageable: %s", serial_numbers)

        # Phase 1 + 2: migration → normal
        if not self._wait_for_system_mode(serial_numbers):
            return False

        # Phase 3: greenfield shortcut (skipped for POAP bootstrap)
        if not skip_greenfield_check and self._is_greenfield_debug_enabled():
            self.log.info("Greenfield debug flag enabled — skipping reload detection")
            return True

        if skip_greenfield_check:
            self.log.info("Greenfield debug check skipped (POAP bootstrap — device always reboots)")

        # Phase 4: wait for "unreachable" (switch is reloading)
        if not self._wait_for_discovery_state(serial_numbers, "unreachable"):
            return False

        # Phase 5: wait for "ok" (switch is ready)
        return self._wait_for_discovery_state(serial_numbers, "ok")

    def wait_for_rma_switch_ready(
        self,
        serial_numbers: list[str],
    ) -> bool:
        """Wait for RMA replacement switches to become manageable.

        RMA replacement switches come up via POAP bootstrap and never enter
        migration mode.  Three phases are run in order:

        1. Wait for each new serial to appear in the fabric inventory.
           The controller registers the switch after ``provisionRMA``
           completes, but it may take a few polling cycles.
        2. Wait for discovery status ``ok``.

        ## Parameters

        - `serial_numbers`: New (replacement) switch serial numbers to monitor.

        ## Returns

            ``True`` if all switches reach ``ok`` status, ``False`` on timeout.
        -"""
        self.log.info(
            "Waiting for RMA replacement switch(es) to become ready (skipping migration-mode phase): %s",
            serial_numbers,
        )

        # Phase 1: wait until all new serials appear in the fabric inventory.
        # Rediscovery triggers will 400 until the switch is registered.
        if not self._wait_for_switches_in_fabric(serial_numbers):
            return False

        # Phase 2: wait for ok discovery status.
        return self._wait_for_discovery_state(serial_numbers, "ok")

    def wait_for_post_add_switches(
        self,
        *,
        nxos_reload: list[str],
        nxos_preserve: list[str],
        ready_without_reload: list[str],
        skip_greenfield_check: bool = False,
    ) -> bool:
        """Wait for mixed post-add switches with one poll loop.

        NX-OS greenfield switches must still pass through the historical
        ``normal -> unreachable -> ok`` sequence because they can briefly
        report ``ok`` before the reload begins.  Non-NX platforms and
        preserve-config switches are evaluated against their final expected
        state in the same controller GET loop, avoiding multiple sequential
        polling passes for mixed-platform adds.

        ## Parameters

        - `nxos_reload`: NX-OS greenfield serial numbers that must be seen
                unreachable before final ok.
        - `nxos_preserve`: NX-OS preserve-config serial numbers.
        - `ready_without_reload`: Non-NX serial numbers that are not expected
                to enter the NX-OS reload transition.
        - `skip_greenfield_check`: Bypass greenfield debug shortcut for POAP
                bootstrap/swap flows.

        ## Returns

            ``True`` when all switch sets satisfy their policy, otherwise
            ``False`` on timeout or API failure.
        -"""
        policy_by_serial: dict[str, str] = {}
        for serial_number in nxos_reload:
            policy_by_serial[serial_number] = "nxos_reload"
        for serial_number in nxos_preserve:
            policy_by_serial[serial_number] = "nxos_preserve"
        for serial_number in ready_without_reload:
            policy_by_serial[serial_number] = "ready_without_reload"

        all_serials = list(policy_by_serial)
        if not all_serials:
            return True

        greenfield_debug_enabled = False
        if nxos_reload and not skip_greenfield_check:
            greenfield_debug_enabled = self._is_greenfield_debug_enabled()
            if greenfield_debug_enabled:
                self.log.info("Greenfield debug flag enabled — NX-OS reload detection will be skipped after normal system mode")
        elif skip_greenfield_check and nxos_reload:
            self.log.info("Greenfield debug check skipped (POAP/bootstrap path — NX-OS device is expected to reboot)")

        self.log.info(
            "Waiting for post-add switch readiness: nxos_reload=%s, nxos_preserve=%s, ready_without_reload=%s",
            nxos_reload,
            nxos_preserve,
            ready_without_reload,
        )

        saw_unreachable: set[str] = set()

        for attempt in range(1, self.max_attempts + 1):
            switch_data = self._fetch_switch_data()
            if switch_data is None:
                return False

            switch_index = {sw.get("serialNumber"): sw for sw in switch_data}
            pending: list[str] = []
            rediscover: list[str] = []

            for serial_number in all_serials:
                sw = switch_index.get(serial_number)
                if sw is None:
                    pending.append(serial_number)
                    continue

                additional_data = sw.get("additionalData", {})
                status = additional_data.get("discoveryStatus", "").lower()
                system_mode = additional_data.get("systemMode", "").lower()
                policy = policy_by_serial[serial_number]

                if policy == "nxos_preserve":
                    if system_mode != "normal":
                        pending.append(serial_number)
                    continue

                if policy == "ready_without_reload":
                    if status not in self.MANAGEABLE_STATUSES or system_mode not in self.READY_SYSTEM_MODES:
                        pending.append(serial_number)
                        rediscover.append(serial_number)
                    continue

                if system_mode != "normal":
                    pending.append(serial_number)
                    continue

                if greenfield_debug_enabled:
                    continue

                if status == "unreachable":
                    saw_unreachable.add(serial_number)
                    pending.append(serial_number)
                    continue

                if serial_number in saw_unreachable and status == "ok":
                    continue

                pending.append(serial_number)
                rediscover.append(serial_number)

            if not pending:
                self.log.info(
                    "All post-add switches reached expected readiness (attempt %s)",
                    attempt,
                )
                return True

            self._trigger_rediscovery(rediscover)
            self.log.debug(
                "Attempt %s/%s: %s post-add switch(es) still pending: %s",
                attempt,
                self.max_attempts,
                len(pending),
                pending,
            )
            time.sleep(self.wait_interval * self._REDISCOVERY_SLEEP_FACTOR)

        self.log.warning("Timeout waiting for post-add switches to become ready: %s", pending)
        return False

    def wait_for_discovery(
        self,
        seed_ip: str,
        max_attempts: int | None = None,
        wait_interval: int | None = None,
    ) -> dict[str, Any] | None:
        """Poll until a single switch discovery completes.

        ## Parameters

        - `seed_ip`: IP address of the switch being discovered.
        - `max_attempts`: Override max attempts (default ``30``).
        - `wait_interval`: Override interval in seconds (default ``5``).

        ## Returns

        - Discovery data dict on success, ``None`` on failure or timeout.
        """
        attempts = max_attempts or 30
        interval = wait_interval or self.wait_interval

        self.log.info("Waiting for discovery of: %s", seed_ip)

        for attempt in range(attempts):
            status = self._get_discovery_status(seed_ip)

            if status and status.get("status") in self.MANAGEABLE_STATUSES:
                self.log.info("Discovery completed for %s", seed_ip)
                return status

            if status and status.get("status") in self.FAILED_STATUSES:
                self.log.error("Discovery failed for %s: %s", seed_ip, mask_log_fields(status, self.nd.module.params))
                return None

            self.log.debug("Discovery attempt %s/%s for %s", attempt + 1, attempts, seed_ip)
            time.sleep(interval)

        self.log.warning("Discovery timeout for %s", seed_ip)
        return None

    # =====================================================================
    # Phase Helpers – System Mode
    # =====================================================================

    def _wait_for_system_mode(self, serial_numbers: list[str]) -> bool:
        """Poll until all switches transition from migration mode to normal mode.

        ## Parameters

        - `serial_numbers`: Switch serial numbers to monitor.

        ## Returns

            ``True`` when all switches are in ``normal`` mode,
            ``False`` on timeout or API failure.
        -"""
        # Sub-phase A: exit "migration" mode
        pending = self._poll_system_mode(
            serial_numbers,
            target_mode="migration",
            expect_match=True,
        )
        if pending is None:
            return False

        # Sub-phase B: enter "normal" mode
        pending = self._poll_system_mode(
            serial_numbers,
            target_mode="normal",
            expect_match=False,
        )
        if pending is None:
            return False

        self.log.info("All switches in normal system mode — proceeding to discovery checks")
        return True

    def _poll_system_mode(
        self,
        serial_numbers: list[str],
        target_mode: str,
        expect_match: bool,
    ) -> list[str] | None:
        """Poll until no switches remain in (or outside) ``target_mode``.

        ## Parameters

        - `serial_numbers`: Switches to check.
        - `target_mode`: System mode string (e.g. ``"migration"``).
        - `expect_match`: When ``True``, waits for switches to leave
                            ``target_mode``. When ``False``, waits for
                            switches to enter ``target_mode``.

        ## Returns

        - Empty list on success, ``None`` on timeout or API error.
        """
        pending = list(serial_numbers)
        label = f"exit '{target_mode}'" if expect_match else f"enter '{target_mode}'"

        for attempt in range(1, self.max_attempts + 1):
            if not pending:
                return pending

            switch_data = self._fetch_switch_data()
            if switch_data is None:
                return None

            remaining = self._filter_by_system_mode(pending, switch_data, target_mode, expect_match)

            if not remaining:
                self.log.info("All switches %s mode (attempt %s)", label, attempt)
                return remaining

            pending = remaining
            self.log.debug(
                "Attempt %s/%s: %s switch(es) waiting to %s: %s",
                attempt,
                self.max_attempts,
                len(pending),
                label,
                pending,
            )
            time.sleep(self.wait_interval * self._MIGRATION_SLEEP_FACTOR)

        self.log.warning("Timeout waiting for switches to %s: %s", label, pending)
        return None

    # =====================================================================
    # Filtering (static, pure-logic helpers)
    # =====================================================================

    @staticmethod
    def _filter_by_system_mode(
        serial_numbers: list[str],
        switch_data: list[dict[str, Any]],
        target_mode: str,
        expect_match: bool,
    ) -> list[str]:
        """Return serial numbers that have NOT yet satisfied the mode check.

        ## Parameters

        - `serial_numbers`: Switches to inspect.
        - `switch_data`: Raw switch dicts from the GET API.
        - `target_mode`: e.g. ``"migration"`` or ``"normal"``.
        - `expect_match`: When ``True``, waits for switches to leave
                            ``target_mode``. When ``False``, waits for
                            switches to enter ``target_mode``.

        ## Returns

        - Serial numbers still waiting.
        """
        switch_index = {sw.get("serialNumber"): sw for sw in switch_data}
        remaining: list[str] = []
        for sn in serial_numbers:
            sw = switch_index.get(sn)
            if sw is None:
                remaining.append(sn)
                continue
            mode = sw.get("additionalData", {}).get("systemMode", "").lower()
            # expect_match=True:  "still in target_mode" → not done
            # expect_match=False: "not yet in target_mode" → not done
            still_waiting = (mode == target_mode) if expect_match else (mode != target_mode)
            if still_waiting:
                remaining.append(sn)
        return remaining

    @staticmethod
    def _filter_by_discovery_status(
        serial_numbers: list[str],
        switch_data: list[dict[str, Any]],
        target_state: str,
    ) -> list[str]:
        """Return serial numbers not yet at ``target_state``.

        ## Parameters

        - `serial_numbers`: Switches to inspect.
        - `switch_data`: Raw switch dicts from the GET API.
        - `target_state`: e.g. ``"unreachable"`` or ``"ok"``.

        ## Returns

        - Serial numbers still waiting.
        """
        switch_index = {sw.get("serialNumber"): sw for sw in switch_data}
        remaining: list[str] = []
        for sn in serial_numbers:
            sw = switch_index.get(sn)
            if sw is None:
                remaining.append(sn)
                continue
            status = sw.get("additionalData", {}).get("discoveryStatus", "").lower()
            if status != target_state:
                remaining.append(sn)
        return remaining

    # =====================================================================
    # Phase Helpers – Discovery Status
    # =====================================================================

    def _wait_for_discovery_state(
        self,
        serial_numbers: list[str],
        target_state: str,
    ) -> bool:
        """Poll until all switches reach the given discovery status.

        Triggers rediscovery on each iteration for switches that have not
        yet reached the target state.

        ## Parameters

        - `serial_numbers`: Switch serial numbers to monitor.
        - `target_state`: Expected discovery status, e.g. ``"unreachable"``
                            or ``"ok"``.

        ## Returns

            ``True`` when all switches reach ``target_state``,
            ``False`` on timeout.
        -"""
        pending = list(serial_numbers)

        for attempt in range(1, self.max_attempts + 1):
            if not pending:
                return True

            switch_data = self._fetch_switch_data()
            if switch_data is None:
                return False

            pending = self._filter_by_discovery_status(pending, switch_data, target_state)

            if not pending:
                self.log.info(
                    "All switches reached '%s' state (attempt %s)",
                    target_state,
                    attempt,
                )
                return True

            self._trigger_rediscovery(pending)
            self.log.debug(
                "Attempt %s/%s: %s switch(es) not yet '%s': %s",
                attempt,
                self.max_attempts,
                len(pending),
                target_state,
                pending,
            )
            time.sleep(self.wait_interval * self._REDISCOVERY_SLEEP_FACTOR)

        self.log.warning("Timeout waiting for '%s' state: %s", target_state, serial_numbers)
        return False

    # =====================================================================
    # API Helpers
    # =====================================================================

    def _wait_for_switches_in_fabric(
        self,
        serial_numbers: list[str],
    ) -> bool:
        """Poll until all serial numbers appear in the fabric inventory.

        After ``provisionRMA`` the controller registers the new switch
        asynchronously.  Rediscovery requests will fail with 400
        "Switch not found" until the switch is registered, so we must
        wait for it to appear before triggering any rediscovery.

        ## Parameters

        - `serial_numbers`: Switch serial numbers to wait for.

        ## Returns

            ``True`` when all serials are present, ``False`` on timeout.
        -"""
        pending = list(serial_numbers)
        self.log.info(
            "Waiting for %s switch(es) to appear in fabric inventory: %s",
            len(pending),
            pending,
        )

        for attempt in range(1, self.max_attempts + 1):
            if not pending:
                return True

            switch_data = self._fetch_switch_data()
            if switch_data is None:
                # API error — keep waiting
                time.sleep(self.wait_interval)
                continue

            known_serials = {sw.get("serialNumber") for sw in switch_data}
            pending = [sn for sn in pending if sn not in known_serials]

            if not pending:
                self.log.info(
                    "All RMA switch(es) now visible in fabric inventory (attempt %s)",
                    attempt,
                )
                return True

            self.log.debug(
                "Attempt %s/%s: %s switch(es) not yet in fabric: %s",
                attempt,
                self.max_attempts,
                len(pending),
                pending,
            )
            time.sleep(self.wait_interval)

        self.log.warning("Timeout waiting for switches to appear in fabric: %s", pending)
        return False

    def _fetch_switch_data(
        self,
    ) -> list[dict[str, Any]] | None:
        """GET current switch data for the fabric.

        ## Returns

        - List of switch dicts, or ``None`` on failure.
        """
        try:
            response = self.nd.request(
                self.ep_switches_get.path,
                verb=self.ep_switches_get.verb,
            )
            return response.get("switches", [])
        except _REQUEST_ERRORS as e:
            detail = mask_log_fields(str(e), self.nd.module.params, getattr(e, "response_payload", None))
            self.log.error("Failed to fetch switch data: %s", detail)
            return None

    def _trigger_rediscovery(self, serial_numbers: list[str]) -> None:
        """POST a rediscovery request for the given switches.

        ## Parameters

        - `serial_numbers`: Switch serial numbers to rediscover.
        """
        if not serial_numbers:
            return

        payload = {"switchIds": serial_numbers}
        self.log.info("Triggering rediscovery for: %s", serial_numbers)
        try:
            self.nd.request(
                self.ep_rediscover.path,
                verb=self.ep_rediscover.verb,
                data=payload,
            )
        except _REQUEST_ERRORS as e:
            detail = mask_log_fields(str(e), self.nd.module.params, getattr(e, "response_payload", None))
            self.log.warning("Failed to trigger rediscovery: %s", detail)

    def _get_discovery_status(
        self,
        seed_ip: str,
    ) -> dict[str, Any] | None:
        """GET discovery status for a single switch by IP.

        ## Parameters

        - `seed_ip`: IP address of the switch.

        ## Returns

        - Switch dict from the discovery API, or ``None``.
        """
        try:
            response = self.nd.request(
                self.ep_inventory_discover.path,
                verb=self.ep_inventory_discover.verb,
            )
            for switch in response.get("switches", []):
                if switch.get("ip") == seed_ip or switch.get("ipaddr") == seed_ip:
                    return switch
            return None
        except _REQUEST_ERRORS as e:
            detail = mask_log_fields(str(e), self.nd.module.params, getattr(e, "response_payload", None))
            self.log.debug("Discovery status check failed: %s", detail)
            return None

    def _is_greenfield_debug_enabled(self) -> bool:
        """
        # Summary

        Check whether the fabric has the greenfield debug flag enabled.

        ## Returns

        - ``True`` if the flag is ``"enable"``, ``False`` otherwise.

        ## Raises

        None
        """

        try:
            greenfield_debug_enabled = self.fabric_details_cache.is_greenfield_debug_enabled()
            self.log.debug("Greenfield debug flag enabled: %s", greenfield_debug_enabled)
            return greenfield_debug_enabled
        except _REQUEST_ERRORS as e:
            detail = mask_log_fields(str(e), self.nd.module.params, getattr(e, "response_payload", None))
            self.log.debug("Failed to get greenfield debug flag: %s", detail)
            return False
