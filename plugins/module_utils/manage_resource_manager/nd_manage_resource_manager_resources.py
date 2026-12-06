# Copyright: (c) 2026, Jeet Ram (@jeeram) <jeeram@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

import copy
import logging
import time

from ansible_collections.cisco.nd.plugins.module_utils.nd_v2 import NDModule
from ansible_collections.cisco.nd.plugins.module_utils.rest.results import Results
from ansible_collections.cisco.nd.plugins.module_utils.nd_output import NDOutput
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum, OperationType
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_resource_manager.resource_manager_config_model import (
    ResourceManagerConfigModel,
    split_shared_vtep_entity,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_resource_manager.resource_manager_response_model import ResourceManagerResponse
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_resource_manager.remove_resource_by_id_request_model import (
    RemoveResourcesByIdsRequest,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_resource_manager.remove_resource_by_id_response_model import (
    RemoveResourcesByIdsResponse,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_resource_manager.resource_manager_request_model import (
    ResourceManagerBatchRequest,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_resource_manager.resource_manager_response_model import (
    ResourcesManagerBatchResponse,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics_resources import (
    EpManageFabricResourcesGet,
    EpManageFabricResourcesPost,
    EpManageFabricResourcesActionsRemovePost,
)
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics import EpManageFabricsGet
from ansible_collections.cisco.nd.plugins.module_utils.common.exceptions import NDModuleError
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_switches.switch_data_models import (
    SwitchDataModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.constants import (
    FABRIC_TYPE_STRING_MAP,
    is_pool_supported,
)
from ansible_collections.cisco.nd.plugins.module_utils.fabric_inventory import FabricSwitchInventory
from ansible_collections.cisco.nd.plugins.module_utils.manage_resource_manager.resource_manager_diff import ResourceManagerDiffEngine
from ansible_collections.cisco.nd.plugins.module_utils.manage_resource_manager.resource_manager_helpers import ResourceManagerResourceHelpersMixin


class _PaginationInconsistency(ValueError):
    """Raised when ND pagination cannot prove that a query result is complete."""


# =========================================================================
# Resource Manager module
# =========================================================================


class NDResourceManagerModule(ResourceManagerResourceHelpersMixin):
    """
    Manage resources in Cisco Nexus Dashboard via the ND Manage v1 API.

    Uses pydantic models for input validation and smart endpoints for path/verb generation.
    Preserves the same business logic as nd_manage_resource_manager.py.
    """

    RESOURCE_PAGE_SIZE = 100
    PAGINATION_SNAPSHOT_ATTEMPTS = 6
    PAGINATION_RETRY_DELAY_SECONDS = 2

    def __init__(
        self,
        nd: NDModule,
        results: Results,
        log: logging.Logger | None = None,
    ):
        """Initialise the module and resolve fabric/state from ND params.

        Resource inventory is intentionally loaded after validation in
        ``manage_state()`` so gathered, merged, and deleted states can use paginated
        and, where safe, API-filtered candidate reads instead of a constructor-time
        fabric-wide scan.

        Args:
            nd: Initialised ``NDModule`` wrapper that holds the Ansible module params
                and the underlying ``RestSend`` HTTP client.
            results: ``Results`` instance used to accumulate API call results and
                build the final module output.
            log: External logger if provided. If not, a module-level logger
                (``logging.getLogger("nd.NDResourceManagerModule")``) is used.
        """
        self.nd = nd
        self.results = results
        self.log = log if log is not None else logging.getLogger("nd.NDResourceManagerModule")
        self.fabric = nd.params.get("fabric_name") or nd.params.get("fabric")
        self.state = nd.params["state"]
        self.config = nd.params.get("config") or []
        if self.state == "gathered":
            self.config = ResourceManagerConfigModel.validate_gathered_config(self.config)

        self.fabric_type = None
        if self.config:
            self.fabric_type = self._get_fabric_type()

            # Enforce fabric/pool compatibility before any further processing.
            self._validate_pool_support_precheck()

        # ND-compatible tracking dicts
        self.changed_dict = [{"merged": [], "deleted": [], "gathered": [], "debugs": []}]
        self.api_responses = []

        # Cached GET results — resources
        self._all_resources = []
        self._resources_fetched = False

        # Translate playbook switch IPs to switch IDs through the shared fabric inventory helper.
        self.config = self._resolve_switch_ids_in_config(self.config)

        # Resource collections — populated after validation in manage_state.
        self.existing: list[ResourceManagerResponse] = []
        self.previous: list[ResourceManagerResponse] = []
        self.proposed: list[ResourceManagerConfigModel] = []

        # NDOutput for building consistent Ansible output across all states
        self.output: NDOutput = NDOutput(output_level=nd.params.get("output_level", "normal"))

        # Proposed config list (plain dicts) for NDOutput proposed field
        self._proposed_list: list = []

        # Propagate Results metadata so every register_api_call() inherits state/check_mode
        self.results.state = self.state
        self.results.check_mode = nd.module.check_mode

        self.log.info(
            "NDResourceManagerModule initialized: fabric=%s, state=%s, config_count=%s",
            self.fabric,
            self.state,
            len(self.config),
        )

    def _get_fabric_type(self) -> str:
        """Fetch the fabric and return ``management.type`` for validation context."""
        ep = EpManageFabricsGet(fabric_name=self.fabric)
        self.log.debug("_get_fabric_type: querying fabric details for fabric=%s", self.fabric)
        fabric_data = self.nd.request(ep.path, ep.verb)

        if not isinstance(fabric_data, dict):
            raise ValueError("Unable to determine fabric type for fabric '{0}': invalid fabric response".format(self.fabric))

        management = fabric_data.get("management")
        fabric_type = management.get("type") if isinstance(management, dict) else None

        if not isinstance(fabric_type, str) or not fabric_type.strip():
            raise ValueError("Unable to determine fabric type for fabric '{0}': missing management.type".format(self.fabric))

        fabric_type = fabric_type.strip()
        if fabric_type not in FABRIC_TYPE_STRING_MAP:
            raise ValueError("Unsupported fabric type '{0}' for fabric '{1}'".format(fabric_type, self.fabric))

        self.log.debug("_get_fabric_type: resolved management.type='%s' for fabric=%s", fabric_type, self.fabric)
        return fabric_type

    def _validate_pool_support_precheck(self):
        """Collect unsupported pool names before failing for the target fabric."""
        self.log.debug(
            "_validate_pool_support_precheck: starting validation for fabric_type=%s, config_count=%s",
            self.fabric_type,
            len(self.config),
        )
        validated_count = 0
        skipped_count = 0
        unsupported_pools = []
        for idx, item in enumerate(self.config):
            if not isinstance(item, dict):
                skipped_count += 1
                self.log.debug("_validate_pool_support_precheck: skipping non-dict config at index=%s", idx)
                continue
            pool_name = item.get("pool_name")
            if pool_name is None:
                skipped_count += 1
                self.log.debug("_validate_pool_support_precheck: skipping config index=%s with no pool_name", idx)
                continue

            pool_name_str = str(pool_name).strip()
            if not pool_name_str:
                skipped_count += 1
                self.log.debug("_validate_pool_support_precheck: skipping blank pool_name at config index=%s", idx)
                continue

            if not is_pool_supported(self.fabric_type, pool_name_str):
                self.log.error(
                    "_validate_pool_support_precheck: unsupported pool_name=%s at config index=%s for fabric_type=%s",
                    pool_name_str,
                    idx,
                    self.fabric_type,
                )
                unsupported_pools.append(
                    {
                        "index": idx,
                        "pool_name": pool_name_str,
                        "fabric_type": self.fabric_type,
                    }
                )
                continue
            validated_count += 1

        if unsupported_pools:
            unsupported_details = ", ".join("config index {0}: '{1}'".format(item["index"], item["pool_name"]) for item in unsupported_pools)
            error_msg = "Unsupported pool_name values for fabric type '{0}': {1}".format(
                self.fabric_type,
                unsupported_details,
            )
            self.log.error("_validate_pool_support_precheck: %s", error_msg)
            raise ValueError(error_msg)

        self.log.debug(
            "_validate_pool_support_precheck: completed validation for fabric_type=%s, validated=%s, skipped=%s",
            self.fabric_type,
            validated_count,
            skipped_count,
        )

    # ------------------------------------------------------------------
    # Results registration helper
    # ------------------------------------------------------------------

    def _register_result(self, action, operation_type, message, changed, diff=None, verb=HttpVerbEnum.GET, path="", payload=None):
        """Register a successful API call result with the Results tracker.

        Centralises the repeated pattern of setting action, operation_type,
        response_current, result_current, diff_current and calling
        ``register_api_call()``.  All calls use ``RETURN_CODE=200`` and
        ``success=True``; error paths in the main module entry point set
        these fields directly.

        Args:
            action: Short label for the operation (e.g. ``'merge'``, ``'delete'``, ``'gathered'``).
            operation_type: ``OperationType`` enum value.
            message: Human-readable message for ``response_current["MESSAGE"]``.
            changed: Whether the operation mutated state.
            diff: Diff dict to attach when provided. Defaults to ``{}``.
            verb: ``HttpVerbEnum`` value for the HTTP method used.  Defaults to ``GET``.
            path: API endpoint path string.  Defaults to ``""``.
            payload: Request payload dict, or ``None`` for GET / no-body requests.
        """
        self.results.action = action
        self.results.operation_type = operation_type
        self.results.verb_current = verb
        self.results.path_current = path
        self.results.payload_current = payload
        self.results.response_current = {"RETURN_CODE": 200, "MESSAGE": message}
        self.results.result_current = {"success": True, "changed": changed}
        self.results.diff_current = diff if diff is not None else {}
        self.results.register_api_call()

    # ------------------------------------------------------------------
    # Input validation
    # ------------------------------------------------------------------

    def _validate_required_fields_compat(self):
        """Preserve legacy first-missing-field error messages for modifying states."""
        for item in self.config:
            for field in ("scope_type", "pool_type", "pool_name", "entity_name"):
                if item.get(field) is None:
                    self.log.error(
                        "Mandatory parameter '%s' is missing in config item: %s",
                        field,
                        item,
                    )
                    raise ValueError("Mandatory parameter '{0}' missing".format(field))

            if item.get("scope_type") != "fabric" and not item.get("switches"):
                self.log.error(
                    "'switches' is required for scope_type='%s' but is missing in config item: %s",
                    item.get("scope_type"),
                    item,
                )
                raise ValueError("switches : Required parameter not found")

    def _validate_input(self):
        """Validate playbook config items and return typed proposed config.

        ``ResourceManagerConfigModel`` is the primary validation surface. For
        ``merged`` and ``deleted`` it enforces mandatory fields, resource format,
        strict ID pool names, pool/scope compatibility, and required switch lists.
        For ``gathered`` it validates any supplied filter fields while allowing
        partial criteria such as only ``entity_name`` or only ``pool_name``.

        Raises:
            ValueError: On any validation failure.

        Returns:
            Validated config models for ``merged``/``deleted``. Gathered returns
            an empty list because gathered config is used as raw filter criteria.
        """
        self.log.info(
            "Validating input: state=%s, config_count=%s",
            self.state,
            len(self.config),
        )

        if not self.config:
            if self.state in ("merged", "deleted"):
                self.log.error(
                    "'config' is mandatory for state '%s' but was not provided",
                    self.state,
                )
                raise ValueError("'config' element is mandatory for state '{0}'".format(self.state))
            return []

        fabric_type = getattr(self, "fabric_type", None)

        if self.state != "gathered":
            self._validate_required_fields_compat()
            return ResourceManagerDiffEngine.validate_configs(
                self.config,
                self.state,
                log=self.log,
                fabric_type=fabric_type,
            )

        self.config = ResourceManagerConfigModel.validate_gathered_config(
            self.config,
            fabric_type=fabric_type,
        )
        return []

    # ------------------------------------------------------------------
    # ND API interaction helpers
    # ------------------------------------------------------------------

    def _build_resources_get_endpoint(self, pool_name=None, switch_id=None, filter_expr=None, max_results=None, offset=None):
        """Build a resources GET endpoint with safe optional query parameters."""
        self.log.debug(
            "_build_resources_get_endpoint: fabric=%s, pool_name=%s, switch_id=%s, filter_expr=%s, max=%s, offset=%s",
            self.fabric,
            pool_name,
            switch_id,
            filter_expr,
            max_results,
            offset,
        )
        ep = EpManageFabricResourcesGet(fabric_name=self.fabric)
        if pool_name:
            ep.endpoint_params.pool_name = pool_name
        if switch_id:
            ep.endpoint_params.switch_id = switch_id
        if filter_expr:
            ep.lucene_params.filter = filter_expr
        if max_results is not None:
            ep.lucene_params.max = max_results
        if offset is not None:
            ep.lucene_params.offset = offset
        self.log.debug("_build_resources_get_endpoint: built path=%s, verb=%s", ep.path, ep.verb)
        return ep

    def _resources_from_response(self, data):
        """Extract a resources list from supported ND API response shapes."""
        if isinstance(data, list):
            self.log.debug("_resources_from_response: response is bare list with %s resource(s)", len(data))
            return data
        if isinstance(data, dict) and isinstance(data.get("resources"), list):
            self.log.debug(
                "_resources_from_response: response dict contains resources list with %s resource(s)",
                len(data["resources"]),
            )
            return data["resources"]
        if isinstance(data, dict) and data and "resources" not in data and "meta" not in data:
            self.log.debug("_resources_from_response: response is single resource dict, wrapping in list")
            return [data]
        self.log.debug(
            "_resources_from_response: response shape has no resources, treating as empty (type=%s)",
            type(data).__name__,
        )
        return []

    def _remaining_from_response(self, data):
        """Return ``meta.counts.remaining`` from a response when present."""
        if not isinstance(data, dict):
            self.log.debug("_remaining_from_response: response is %s, no pagination metadata", type(data).__name__)
            return None
        meta = data.get("meta")
        if not isinstance(meta, dict):
            self.log.debug("_remaining_from_response: no meta dict in response")
            return None
        counts = meta.get("counts")
        if not isinstance(counts, dict):
            self.log.debug("_remaining_from_response: no meta.counts dict in response")
            return None
        remaining = counts.get("remaining")
        if remaining is None:
            self.log.debug("_remaining_from_response: meta.counts.remaining is absent")
            return None
        try:
            remaining_int = int(remaining)
            self.log.debug("_remaining_from_response: remaining_raw=%s, remaining_int=%s", remaining, remaining_int)
            return remaining_int
        except (TypeError, ValueError):
            self.log.debug("_remaining_from_response: remaining value is not an integer: %s", remaining)
            return None

    def _total_from_response(self, data):
        """Return ``meta.counts.total`` and reject malformed totals."""
        if not isinstance(data, dict):
            return None
        meta = data.get("meta")
        counts = meta.get("counts") if isinstance(meta, dict) else None
        if not isinstance(counts, dict) or "total" not in counts:
            return None
        total = counts.get("total")
        try:
            total_int = int(total)
        except (TypeError, ValueError) as exc:
            raise _PaginationInconsistency(f"API returned an invalid pagination total: {total!r}") from exc
        if total_int < 0:
            raise _PaginationInconsistency(f"API returned a negative pagination total: {total_int}")
        return total_int

    def _has_next_page(self, data):
        """Return True when response metadata advertises a next page."""
        if not isinstance(data, dict):
            self.log.debug("_has_next_page: response is %s, no next-page metadata", type(data).__name__)
            return False
        meta = data.get("meta")
        if not isinstance(meta, dict):
            self.log.debug("_has_next_page: no meta dict in response")
            return False
        links = meta.get("links")
        has_next = isinstance(links, dict) and bool(links.get("next"))
        self.log.debug("_has_next_page: has_next=%s, next=%s", has_next, links.get("next") if isinstance(links, dict) else None)
        return has_next

    def _parse_resource_list(self, raw_list):
        """Normalise raw resource entries to response models, preserving raw dicts on parse failure."""
        self.log.debug("_parse_resource_list: parsing %s raw resource item(s)", len(raw_list))
        resources = []
        for raw in raw_list:
            try:
                resource_model = ResourceManagerResponse.from_response(raw)
                self.log.debug(
                    "Parsed resource: entity_name=%s, pool_name=%s",
                    getattr(resource_model, "entity_name", None),
                    getattr(resource_model, "pool_name", None),
                )
                resources.append(resource_model)
            except Exception as exc:
                self.log.warning(
                    "Failed to parse resource into ResourceManagerResponse (keeping raw): %s | raw=%s",
                    exc,
                    raw,
                )
                resources.append(raw)
        self.log.debug("_parse_resource_list: parsed %s resource item(s)", len(resources))
        return resources

    def _fetch_resources_paginated(self, pool_name=None, switch_id=None, filter_expr=None):
        """Fetch a complete resource inventory with bounded snapshot retries."""
        self.log.info(
            "_fetch_resources_paginated: starting resource fetch for fabric=%s, pool_name=%s, switch_id=%s, filter_expr=%s",
            self.fabric,
            pool_name,
            switch_id,
            filter_expr,
        )
        for attempt in range(1, self.PAGINATION_SNAPSHOT_ATTEMPTS + 1):
            try:
                return self._fetch_resources_paginated_once(pool_name, switch_id, filter_expr)
            except _PaginationInconsistency as exc:
                if attempt == self.PAGINATION_SNAPSHOT_ATTEMPTS:
                    raise ValueError(
                        f"Resource pagination remained inconsistent after {attempt} attempts "
                        f"(fabric={self.fabric}, pool_name={pool_name}, switch_id={switch_id}, "
                        f"filter_expr={filter_expr}): {exc}"
                    ) from exc
                delay = self.PAGINATION_RETRY_DELAY_SECONDS * attempt
                self.log.warning(
                    "_fetch_resources_paginated: inconsistent snapshot on attempt=%s; restarting from offset=0 after %s second(s): %s",
                    attempt,
                    delay,
                    exc,
                )
                time.sleep(delay)

        raise AssertionError("unreachable pagination retry state")

    def _fetch_resources_paginated_once(self, pool_name=None, switch_id=None, filter_expr=None):
        """Fetch one complete pagination snapshot or raise an inconsistency error."""
        resources = []
        seen_resources = {}
        offset = 0
        page_size = self.RESOURCE_PAGE_SIZE
        visited_offsets = set()
        page_count = 0
        expected_total = None

        while True:
            if offset in visited_offsets:
                raise _PaginationInconsistency(f"repeated offset={offset}, unique_count={len(resources)}, expected_total={expected_total}")
            visited_offsets.add(offset)
            page_count += 1

            ep = self._build_resources_get_endpoint(
                pool_name=pool_name,
                switch_id=switch_id,
                filter_expr=filter_expr,
                max_results=page_size,
                offset=offset,
            )
            api_start = time.monotonic()
            try:
                data = self.nd.request(ep.path, ep.verb)
            except NDModuleError as exc:
                api_elapsed = time.monotonic() - api_start
                if exc.status == 404:
                    if resources or expected_total:
                        raise _PaginationInconsistency(f"received 404 at offset={offset} before expected_total={expected_total} was reached") from exc
                    return []
                raise ValueError(
                    f"_fetch_resources_paginated: GET resources API call failed after {api_elapsed:.3f} second(s) (path={ep.path}, state={self.state})"
                ) from exc
            except _PaginationInconsistency:
                raise
            except Exception as exc:
                api_elapsed = time.monotonic() - api_start
                raise ValueError(
                    f"_fetch_resources_paginated: GET resources API call failed after {api_elapsed:.3f} second(s) (path={ep.path}, state={self.state})"
                ) from exc

            api_elapsed = time.monotonic() - api_start
            raw_list = self._resources_from_response(data)
            remaining = self._remaining_from_response(data)
            total_count = self._total_from_response(data)
            if total_count is not None:
                if expected_total is None:
                    expected_total = total_count
                elif total_count != expected_total:
                    raise _PaginationInconsistency(f"pagination total changed from {expected_total} to {total_count} at offset={offset}")
            has_next = self._has_next_page(data)
            self.log.info(
                "_fetch_resources_paginated: GET resources API response time %.3f second(s) "
                "(path=%s, state=%s, response_count=%s, remaining=%s, total=%s, has_next=%s)",
                api_elapsed,
                ep.path,
                self.state,
                len(raw_list),
                remaining,
                total_count,
                has_next,
            )

            parsed_page = self._parse_resource_list(raw_list)
            unique_before = len(resources)
            for resource in parsed_page:
                resource_id = self._get_resource_id(resource)
                resource_key = ("id", resource_id) if resource_id is not None else ("key", self._resource_unique_key(resource))
                if resource_key in seen_resources:
                    if resource_id is not None:
                        self._check_shared_vtep_observations(resource_id, seen_resources[resource_key], resource)
                    continue
                seen_resources[resource_key] = resource
                resources.append(resource)
            batch_count = len(raw_list)
            unique_added = len(resources) - unique_before
            self.log.info(
                "_fetch_resources_paginated: pagination iteration=%s "
                "(offset=%s, page_size=%s, fetched_this_page=%s, unique_added=%s, cumulative_unique=%s, remaining=%s, total=%s, has_next=%s)",
                page_count,
                offset,
                page_size,
                batch_count,
                unique_added,
                len(resources),
                remaining,
                total_count,
                has_next,
            )

            # Stop pagination when response is a bare list (no pagination metadata)
            if isinstance(data, list):
                self.log.debug("_fetch_resources_paginated: stopping pagination because response was a bare list")
                return resources

            if expected_total is not None:
                if len(resources) > expected_total:
                    raise _PaginationInconsistency(f"unique_count={len(resources)} exceeded expected_total={expected_total} at offset={offset}")
                if len(resources) == expected_total:
                    if remaining not in (None, 0):
                        raise _PaginationInconsistency(f"unique_count reached total={expected_total}, but remaining={remaining} at offset={offset}")
                    self.log.info(
                        "_fetch_resources_paginated: verified complete snapshot with %s unique resource(s) in %s iteration(s)",
                        expected_total,
                        page_count,
                    )
                    return resources
                if not raw_list:
                    raise _PaginationInconsistency(f"empty page at offset={offset}, unique_count={len(resources)}, expected_total={expected_total}")
                if unique_added == 0:
                    raise _PaginationInconsistency(
                        f"page made no unique progress at offset={offset}, unique_count={len(resources)}, expected_total={expected_total}"
                    )
            elif not raw_list:
                if has_next or (remaining is not None and remaining > 0):
                    raise _PaginationInconsistency(f"empty page at offset={offset} while pagination metadata advertises more resources")
                return resources
            elif unique_added == 0:
                raise _PaginationInconsistency(f"page made no unique progress at offset={offset}")

            next_offset = offset + batch_count
            if next_offset <= offset:
                raise _PaginationInconsistency(f"non-increasing next offset at offset={offset}, response_count={batch_count}")

            if expected_total is not None:
                offset = next_offset
                continue

            if remaining is not None:
                if remaining < 0:
                    raise _PaginationInconsistency(f"API returned negative remaining={remaining} at offset={offset}")
                if remaining == 0:
                    return resources
                offset = next_offset
                continue

            if has_next:
                offset = next_offset
                continue

            if batch_count < page_size:
                return resources

            offset = next_offset

    def _get_all_resources(self):
        """Fetch all existing resources for the fabric from the ND Manage API and cache them."""
        if self._resources_fetched:
            self.log.debug(
                "Resources already cached for fabric=%s: %s resource(s)",
                self.fabric,
                len(self._all_resources),
            )
            return

        self.log.info("Fetching all resources for fabric=%s", self.fabric)
        self._all_resources = self._fetch_resources_paginated()
        self._resources_fetched = True
        self.log.info(
            "Fetched %s resource(s) for fabric=%s",
            len(self._all_resources),
            self.fabric,
        )

    def _resource_unique_key(self, resource):
        """Return a stable fallback key for deduplicating resources without IDs."""
        key = (
            self._get_entity_name(resource),
            self._get_pool_name(resource),
            self._get_resource_value(resource),
            self._get_scope_type(resource),
            self._get_switch_id(resource),
            self._get_vrf_name(resource) or "default",
        )
        self.log.debug("_resource_unique_key: key=%s", key)
        return key

    def _deduplicate_resources(self, resources):
        """Deduplicate resources returned by overlapping filtered API calls."""
        self.log.debug("_deduplicate_resources: starting with %s resource candidate(s)", len(resources))
        deduped = []
        seen_ids = {}
        seen_keys = set()
        for resource in resources:
            resource_id = self._get_resource_id(resource)
            if resource_id is not None:
                earlier = seen_ids.get(resource_id)
                if earlier is not None:
                    self._check_shared_vtep_observations(resource_id, earlier, resource)
                    self.log.debug("_deduplicate_resources: skipping duplicate resource_id=%s", resource_id)
                    continue
                seen_ids[resource_id] = resource
                deduped.append(resource)
                continue

            key = self._resource_unique_key(resource)
            if key in seen_keys:
                self.log.debug("_deduplicate_resources: skipping duplicate fallback key=%s", key)
                continue
            seen_keys.add(key)
            deduped.append(resource)
        self.log.debug(
            "_deduplicate_resources: reduced %s candidate(s) to %s unique resource(s)",
            len(resources),
            len(deduped),
        )
        return deduped

    def _fetch_resources_for_criteria(self, criteria):
        """Fetch and deduplicate resource candidates for a list of query criteria."""
        if not criteria:
            self.log.debug("_fetch_resources_for_criteria: no criteria supplied, returning empty resource list")
            return []

        self.log.info("_fetch_resources_for_criteria: fetching resources for %s criteria item(s)", len(criteria))
        resources = []
        seen_criteria = set()
        for idx, (pool_name, switch_id, filter_expr) in enumerate(criteria):
            criteria_key = (pool_name, switch_id, filter_expr)
            if criteria_key in seen_criteria:
                self.log.debug("_fetch_resources_for_criteria: skipping duplicate criteria[%s]=%s", idx, criteria_key)
                continue
            seen_criteria.add(criteria_key)
            self.log.debug(
                "_fetch_resources_for_criteria: fetching criteria[%s]: pool_name=%s, switch_id=%s, filter_expr=%s",
                idx,
                pool_name,
                switch_id,
                filter_expr,
            )
            resources.extend(
                self._fetch_resources_paginated(
                    pool_name=pool_name,
                    switch_id=switch_id,
                    filter_expr=filter_expr,
                )
            )
        deduped = self._deduplicate_resources(resources)
        self.log.info(
            "_fetch_resources_for_criteria: fetched %s resource candidate(s), %s unique resource(s)",
            len(resources),
            len(deduped),
        )
        return deduped

    def _build_gathered_resource_criteria(self):
        """Build safe filtered GET criteria from gathered config filters.

        The resources GET endpoint can narrow by poolName and switchId. Entity
        names and other documented gathered filters are applied by the final local
        predicate, so criteria with only local-only fields must still fetch a
        candidate inventory instead of producing no API request.
        """
        self.log.debug(
            "_build_gathered_resource_criteria: building criteria from %s gathered filter item(s)",
            len(self.config or []),
        )
        criteria = []
        for idx, filter_item in enumerate(self.config):
            if not self._filter_has_active_criteria(filter_item):
                self.log.debug("_build_gathered_resource_criteria: skipping empty filter item at index=%s", idx)
                continue

            pool_name = filter_item.get("pool_name")
            # TODO(4.2.1) resource-manager-gathered-entity-order-lucene: ND GET may canonicalize endpoint order in
            # devicePair/link entityName values. Exact Lucene filter=entityName:... can then silently omit an existing
            # resource stored under an equivalent endpoint ordering. Gather paginated candidates using poolName and
            # switchId only, then match entity_name locally through _entity_names_match/_normalize_entity_key. Link
            # normalization reverses complete serial/interface endpoint pairs rather than sorting individual segments.
            # Keep filter_expr unset until server-side filtering is verified to preserve equivalent endpoint orderings.
            filter_expr = None
            filter_switches = filter_item.get("switches") or [None]
            for switch_id in filter_switches:
                criteria.append((pool_name, switch_id, filter_expr))
                self.log.debug(
                    "_build_gathered_resource_criteria: added criteria from filter index=%s: pool_name=%s, switch_id=%s, filter_expr=%s",
                    idx,
                    pool_name,
                    switch_id,
                    filter_expr,
                )
        self.log.debug("_build_gathered_resource_criteria: built %s criteria item(s)", len(criteria))
        return criteria

    def _build_modifying_resource_criteria(self):
        """Build pool and switch candidate queries for merged and deleted states."""
        criteria = []
        for config_item in self.config:
            pool_name = config_item.get("pool_name")
            scope_type = config_item.get("scope_type")
            if scope_type == "link":
                criteria.append((None, None, None))
                continue
            if scope_type == "device_interface" and config_item.get("pool_type") == "IP":
                peers = split_shared_vtep_entity(config_item.get("entity_name"), pool_name)
                if peers is not None:
                    # Either peer can be the recorded owner. Read both without
                    # treating the second peer as a second write target.
                    criteria.extend((pool_name, peer, None) for peer in peers)
                    continue
            switches = config_item.get("switches") or [None]
            for switch_id in switches:
                criteria.append((pool_name, switch_id, None))
        return criteria

    def _refresh_existing_resources(self, update_previous=False):
        """Load the current candidate resource snapshot for the active state."""
        self.log.info(
            "_refresh_existing_resources: loading resource snapshot for fabric=%s, state=%s, update_previous=%s",
            self.fabric,
            self.state,
            update_previous,
        )
        if self.state == "gathered":
            if not self.config:
                self.log.debug("_refresh_existing_resources: gathered without config, fetching full paginated inventory")
                resources = self._fetch_resources_paginated()
            else:
                self.log.debug("_refresh_existing_resources: gathered with config, fetching filtered candidate inventory")
                resources = self._fetch_resources_for_criteria(self._build_gathered_resource_criteria())
        else:
            self.log.debug("_refresh_existing_resources: modifying state, fetching filtered candidate inventory")
            resources = self._fetch_resources_for_criteria(self._build_modifying_resource_criteria())

        self._all_resources = resources
        self._resources_fetched = True
        self.existing = list(resources)
        if update_previous:
            self.previous = list(resources)
        self.log.info(
            "_refresh_existing_resources: loaded %s resource(s) for fabric=%s, state=%s",
            len(resources),
            self.fabric,
            self.state,
        )

    def _resolve_switch_ids_in_config(self, config):
        """Translate config ``switches`` values from management IPs to switch IDs.

        Uses ``FabricSwitchInventory`` from ``fabric_inventory.py`` with ``SwitchDataModel`` so
        resource manager shares the same inventory lookup behavior as switch manager.
        Values already provided as switch IDs are preserved.  Unresolved values fail
        early with a clear validation error instead of being passed to the ND API.

        Args:
            config: Raw config list from ``nd.params["config"]``. Not mutated.

        Returns:
            A deep copy of ``config`` with switch IPs replaced by switch IDs.
        """
        config_copy = copy.deepcopy(config or [])

        needs_inventory = any(item.get("switches") for item in config_copy if isinstance(item, dict))
        if not needs_inventory:
            self.log.debug(
                "_resolve_switch_ids_in_config: no switches found in %s config item(s), skipping inventory lookup",
                len(config_copy),
            )
            return config_copy

        self.log.debug(
            "_resolve_switch_ids_in_config: querying switch inventory for fabric=%s to translate %s config item(s)",
            self.fabric,
            len(config or []),
        )

        inventory = FabricSwitchInventory.from_fabric(self.nd, self.fabric, self.log, SwitchDataModel)
        switches_by_ip = inventory.by_ip()
        switches_by_id = inventory.by_id()

        if not getattr(inventory, "switches", None) or (not switches_by_ip and not switches_by_id):
            msg = "No switch inventory found for fabric '{0}'; cannot resolve switches for resource manager config".format(self.fabric)
            self.log.error("_resolve_switch_ids_in_config: %s", msg)
            raise ValueError(msg)

        self.log.debug(
            "_resolve_switch_ids_in_config: inventory indexes built for fabric=%s (by_ip=%s, by_id=%s)",
            self.fabric,
            len(switches_by_ip),
            len(switches_by_id),
        )

        for idx, item in enumerate(config_copy):
            raw_switch_list = item.get("switches") or []
            entity_name = item.get("entity_name")
            scope_type = item.get("scope_type")

            self.log.debug(
                "_resolve_switch_ids_in_config: [%s] entity='%s', scope_type='%s', raw_switch_list=%s",
                idx,
                entity_name,
                scope_type,
                raw_switch_list,
            )

            if not raw_switch_list:
                self.log.debug(
                    "_resolve_switch_ids_in_config: [%s] entity='%s' — no switch list present, skipping translation",
                    idx,
                    entity_name,
                )
                continue

            resolved = []
            for switch_value in raw_switch_list:
                switch_key = str(switch_value).strip()

                if switch_key in switches_by_ip:
                    sw_id = switches_by_ip[switch_key].switch_id
                    self.log.debug(
                        "_resolve_switch_ids_in_config: [%s] entity='%s' switch '%s' -> resolved switchId='%s'",
                        idx,
                        entity_name,
                        switch_value,
                        sw_id,
                    )
                    resolved.append(sw_id)
                    continue

                if switch_key in switches_by_id:
                    self.log.debug(
                        "_resolve_switch_ids_in_config: [%s] entity='%s' switch '%s' is already a switchId",
                        idx,
                        entity_name,
                        switch_value,
                    )
                    resolved.append(switch_key)
                    continue

                msg = (
                    "Switch '{0}' from config item index {1} (entity_name='{2}', "
                    "scope_type='{3}') was not found in fabric '{4}' by management IP "
                    "or switch ID."
                ).format(switch_value, idx, entity_name, scope_type, self.fabric)
                self.log.error("_resolve_switch_ids_in_config: %s", msg)
                raise ValueError(msg)

            if scope_type == "device_interface" and item.get("pool_type") == "IP" and self.state != "gathered":
                peers = split_shared_vtep_entity(entity_name, item.get("pool_name"))
                if peers is not None:
                    self._validate_shared_vtep_targets(peers, resolved, switches_by_id)
            item["switches"] = resolved
            self.log.debug(
                "_resolve_switch_ids_in_config: [%s] entity='%s' final switches list: %s -> %s",
                idx,
                entity_name,
                raw_switch_list,
                resolved,
            )

        self.log.debug(
            "_resolve_switch_ids_in_config: completed, returning %s translated config item(s)",
            len(config_copy),
        )
        return config_copy

    def _validate_shared_vtep_targets(self, peers, selectors, switches_by_id):
        owner, peer = peers
        if selectors != [owner]:
            raise ValueError("A shared VTEP allocation must select exactly its first chassis")
        if owner not in switches_by_id or peer not in switches_by_id:
            raise ValueError(f"Both shared VTEP chassis must be present in fabric '{self.fabric}': {owner}, {peer}")
        for current, expected in (peers, peers[::-1]):
            vpc = switches_by_id[current].vpc_data
            if vpc is not None and vpc.peer_switch_id != expected:
                raise ValueError(f"Switch '{current}' reports a different vPC peer than '{expected}'")

    @staticmethod
    def _shared_vtep_key(peers, pool_name, vrf_name):
        return frozenset(peers), pool_name.upper(), vrf_name or "default"

    def _check_shared_vtep_observations(self, resource_id, earlier, current):
        if not self.proposed:
            return

        copies = (earlier, current)
        for row in copies:
            pool = self._get_pool_name(row)
            peers = split_shared_vtep_entity(self._get_entity_name(row), pool)
            if peers is None:
                continue
            key = self._shared_vtep_key(peers, pool, self._get_vrf_name(row))
            if any(
                cfg.shared_vtep_peers is not None and self._shared_vtep_key(cfg.shared_vtep_peers, cfg.pool_name, cfg.vrf_name) == key for cfg in self.proposed
            ):
                break
        else:
            return

        identities = [
            (
                self._resource_unique_key(row),
                self._get_is_pre_allocated(row),
                self._attr(
                    ResourceManagerDiffEngine._scope_details(row),
                    "interface_name",
                    "interfaceName",
                ),
            )
            for row in copies
        ]
        if identities[0] != identities[1]:
            raise ValueError(f"ND returned conflicting observations for shared VTEP resource ID {resource_id}")

    def _match_shared_vtep_allocations(self):
        """Find a single internally consistent ND reservation for each authored pair."""
        requested = {}
        for cfg in self.proposed:
            peers = cfg.shared_vtep_peers
            if peers is not None:
                key = self._shared_vtep_key(peers, cfg.pool_name, cfg.vrf_name)
                if key in requested:
                    raise ValueError(f"Duplicate shared VTEP intent for '{cfg.entity_name}'")
                requested[key] = cfg
        matched = {}
        if not requested:
            return requested, matched

        for resource in self.existing:
            entity_name = self._get_entity_name(resource)
            pool_name = self._get_pool_name(resource)
            peers = split_shared_vtep_entity(entity_name, pool_name)
            if peers is None:
                continue
            key = self._shared_vtep_key(peers, pool_name, self._get_vrf_name(resource))
            if key not in requested:
                continue
            scope = ResourceManagerDiffEngine._scope_details(resource)
            owner, peer = peers
            resource_id = self._get_resource_id(resource)
            if (
                self._get_scope_type(resource) != "device_interface"
                or self._get_switch_id(resource) != owner
                or self._attr(scope, "interface_name", "interfaceName") != peer
                or not isinstance(resource_id, int)
                or isinstance(resource_id, bool)
                or resource_id <= 0
            ):
                raise ValueError(f"ND returned contradictory shared VTEP allocation identity for '{entity_name}'")
            if key in matched:
                raise ValueError(f"ND returned more than one shared VTEP allocation for '{entity_name}'")
            matched[key] = resource
        return requested, matched

    def _with_shared_vtep_owner(self, cfg, resource):
        # Keep the recorded owner and wire order even if the model reverses
        # the two peers or the operational primary changes.
        return cfg.model_copy(
            update={
                "entity_name": self._get_entity_name(resource),
                "pool_name": self._get_pool_name(resource),
                "switches": [self._get_switch_id(resource)],
            }
        )

    def _align_shared_vtep_owners(self):
        _, matched = self._match_shared_vtep_allocations()
        if not matched:
            return
        for index, cfg in enumerate(self.proposed):
            peers = cfg.shared_vtep_peers
            if peers is not None:
                resource = matched.get(self._shared_vtep_key(peers, cfg.pool_name, cfg.vrf_name))
                if resource is not None:
                    self.proposed[index] = self._with_shared_vtep_owner(cfg, resource)

    def _verify_shared_vtep_readback(self):
        requested, matched = self._match_shared_vtep_allocations()
        for key, cfg in requested.items():
            resource = matched.get(key)
            if self.state == "deleted":
                if resource is not None:
                    raise ValueError(f"Deleted shared VTEP allocation '{cfg.entity_name}' remains in ND")
                continue
            if resource is None:
                raise ValueError(f"ND did not return the shared VTEP allocation '{cfg.entity_name}' after creation")
            exact = self._with_shared_vtep_owner(cfg, resource)
            ResourceManagerDiffEngine.validate_resource_api_fields(self.nd, exact, resource, "Shared VTEP allocation", log=self.log)

    def _validate_batch_create_response_for_failures(self, batch_response, pending_count):
        """Validate batch response for any failed resource creation items.

        Checks that:
        1. Response count matches the request count (no missing items)
        2. Each item in the response has a success-like status (or no status)
        3. No items have failure status values

        Args:
            batch_response: ``ResourcesManagerBatchResponse`` instance with resources list.
            pending_count: Expected number of resources in the response.

        Raises:
            ValueError: On any validation failure (missing responses, non-success status, etc).
        """
        self.log.debug(
            "_validate_batch_create_response_for_failures: validating %s response item(s) against expected count=%s",
            len(batch_response.resources),
            pending_count,
        )

        # Check for response count mismatch (partial success)
        if len(batch_response.resources) != pending_count:
            failed_msg = (
                f"Partial success in batch create: expected {pending_count} responses, "
                f"but received only {len(batch_response.resources)} resource(s). "
                f"Module cannot continue with incomplete batch results."
            )
            self.log.error("_validate_batch_create_response_for_failures: %s", failed_msg)
            raise ValueError(failed_msg)

        # Validate that all items in the response indicate success (not failure status)
        failed_items = []
        for idx, resp_item in enumerate(batch_response.resources):
            entity_name = resp_item.get("entityName") if isinstance(resp_item, dict) else resp_item.entity_name
            status = resp_item.get("status") if isinstance(resp_item, dict) else resp_item.status
            message = resp_item.get("message") if isinstance(resp_item, dict) else resp_item.message

            # Log each response item for debugging
            self.log.debug(
                "_validate_batch_create_response_for_failures: response_item[%s] entity_name=%s, status=%s, message=%s",
                idx,
                entity_name,
                status,
                message,
            )

            # Check if status indicates failure (if status is present and not success-like)
            if status:
                status_lower = str(status).lower()
                # Recognized success status values
                if status_lower not in ("success", "created", "ok", "succeeded"):
                    failed_items.append(
                        {
                            "index": idx,
                            "entity_name": entity_name or "unknown",
                            "status": status,
                            "message": message or "no details provided",
                        }
                    )
                    self.log.error(
                        "_validate_batch_create_response_for_failures: response_item[%s] has failure status: entity_name=%s, status=%s, message=%s",
                        idx,
                        entity_name,
                        status,
                        message,
                    )

        if failed_items:
            failed_details = "\n".join(
                f"  [{item['index']}] entity_name={item['entity_name']}: status={item['status']}, message={item['message']}" for item in failed_items
            )
            failed_msg = f"Partial success in batch create: {len(failed_items)} out of {pending_count} resource(s) failed:\n{failed_details}"
            self.log.error("_validate_batch_create_response_for_failures: %s", failed_msg)
            raise ValueError(failed_msg)

        self.log.info(
            "_validate_batch_create_response_for_failures: all %s resource(s) validated successfully",
            len(batch_response.resources),
        )

    def _validate_remove_response_for_failures(self, remove_response, pending_count):
        """Validate delete response for partial success or per-item failures.

        Checks that:
        1. Response count matches the request count (no missing responses)
        2. Each item in the response has a success-like status when status is present

        Args:
            remove_response: ``RemoveResourcesByIdsResponse`` instance with resources list.
            pending_count: Expected number of resources in the response.

        Raises:
            ValueError: On any validation failure.
        """
        self.log.debug(
            "_validate_remove_response_for_failures: validating %s response item(s) against expected count=%s",
            len(remove_response.resources),
            pending_count,
        )

        if len(remove_response.resources) != pending_count:
            failed_msg = (
                f"Partial success in batch delete: expected {pending_count} responses, "
                f"but received only {len(remove_response.resources)} resource(s). "
                f"Module cannot continue with incomplete batch results."
            )
            self.log.error("_validate_remove_response_for_failures: %s", failed_msg)
            raise ValueError(failed_msg)

        failed_items = []
        for idx, resp_item in enumerate(remove_response.resources):
            resource_value = resp_item.get("resourceValue") if isinstance(resp_item, dict) else resp_item.resource_value
            status = resp_item.get("status") if isinstance(resp_item, dict) else resp_item.status
            message = resp_item.get("message") if isinstance(resp_item, dict) else resp_item.message
            entity_name = resp_item.get("entityName") if isinstance(resp_item, dict) else getattr(resp_item, "entity_name", None)
            pool_name = resp_item.get("poolName") if isinstance(resp_item, dict) else getattr(resp_item, "pool_name", None)

            self.log.debug(
                "_validate_remove_response_for_failures: response_item[%s] resource_value=%s, entity_name=%s, pool_name=%s, status=%s, message=%s",
                idx,
                resource_value,
                entity_name,
                pool_name,
                status,
                message,
            )

            if status:
                status_lower = str(status).lower()
                if status_lower not in ("success", "deleted", "ok", "succeeded"):
                    failed_items.append(
                        {
                            "index": idx,
                            "resource_value": resource_value or "unknown",
                            "entity_name": entity_name or "unknown",
                            "pool_name": pool_name or "unknown",
                            "status": status,
                            "message": message or "no details provided",
                        }
                    )
                    self.log.error(
                        "_validate_remove_response_for_failures: response_item[%s] has failure status: resource_value=%s, entity_name=%s,"
                        " pool_name=%s, status=%s, message=%s",
                        idx,
                        resource_value,
                        entity_name,
                        pool_name,
                        status,
                        message,
                    )

        if failed_items:
            failed_details = "\n".join(
                f"  [{item['index']}] resource_value={item['resource_value']}: status={item['status']}, message={item['message']}" for item in failed_items
            )
            failed_msg = f"Partial success in batch delete: {len(failed_items)} out of {pending_count} resource(s) failed:\n{failed_details}"
            self.log.error("_validate_remove_response_for_failures: %s", failed_msg)
            raise ValueError(failed_msg)

        self.log.info(
            "_validate_remove_response_for_failures: all %s resource(s) validated successfully",
            len(remove_response.resources),
        )

    def manage_merged(self):
        """Create or update resources to match the desired state defined in the playbook.

        Delegates diff computation to ``ResourceManagerDiffEngine.compute_changes`` to
        classify each proposed resource as ``to_add`` (new) or ``to_update`` (value
        changed).  Idempotent resources (already matching) are skipped.

        In check mode, logs what would be deleted and created without issuing any
        API calls. Otherwise, removes existing resources for updates before sending
        a batch POST request containing all pending payloads, and validates each
        item in the response against the sent config via
        ``ResourceManagerDiffEngine.validate_resource_api_fields``.

        Raises:
            NDModuleError: Propagated from ``self.nd.request`` on API failure.
        """
        self.log.info(
            "manage_merged: Processing %s config item(s) for fabric=%s",
            len(self.config),
            self.fabric,
        )

        # Use compute_changes as the canonical diff engine.
        changes = ResourceManagerDiffEngine.compute_changes(self.proposed, self.existing, log=self.log)

        # Propagate partial-match mismatch diagnostics to the output diff (GAP-7).
        self.changed_dict[0]["debugs"].extend(changes["debugs"])

        # Resources that need to be created: new (to_add) or replacement after delete (to_update).
        to_add_items: list[tuple[ResourceManagerConfigModel, str, ResourceManagerResponse]] = changes["to_add"]
        to_update_items: list[tuple[ResourceManagerConfigModel, str, ResourceManagerResponse]] = changes["to_update"]
        shared_replacement = next((cfg.entity_name for cfg, _, _ in to_update_items if cfg.shared_vtep_peers is not None), None)
        if shared_replacement is not None:
            raise ValueError(f"Replacing the existing shared VTEP allocation '{shared_replacement}' is not qualified")
        pending_items: list[tuple[ResourceManagerConfigModel, str, ResourceManagerResponse]] = to_add_items + to_update_items

        if not pending_items:
            self.log.debug("manage_merged: No resources to create (all idempotent).")
            self._register_result("merge", OperationType.QUERY, "all resources idempotent", changed=False)
            return

        update_resource_ids = []
        for cfg, sw, existing_res in to_update_items:
            rid = self._get_resource_id(existing_res)
            if rid is None:
                raise ValueError(
                    "manage_merged: Cannot update resource entity_name={0}, pool_name={1}, scope_type={2}, switch_ip={3}: "
                    "matched existing resource has no resourceId, so the current allocation cannot be released before replacement".format(
                        cfg.entity_name,
                        cfg.pool_name,
                        cfg.scope_type,
                        sw,
                    )
                )
            if rid not in update_resource_ids:
                update_resource_ids.append(rid)
                self.log.debug(
                    "manage_merged: Queuing resource ID '%s' for update deletion (entity_name=%s, pool_name=%s, switch_ip=%s)",
                    rid,
                    cfg.entity_name,
                    cfg.pool_name,
                    sw,
                )
            else:
                self.log.debug("manage_merged: Resource ID '%s' already queued for update deletion, skipping duplicate", rid)

        # Build payload list alongside a cfg reference for post-create validation (GAP-5).
        pending_payloads = []
        for cfg, sw, _existing in pending_items:
            payload = self._build_create_payload(cfg, switch_ip=sw)
            pending_payloads.append((cfg, payload))
            self.log.debug(
                "manage_merged: Queuing resource for batch create: entity_name=%s, pool_name=%s, scope_type=%s, switch_ip=%s",
                cfg.entity_name,
                cfg.pool_name,
                cfg.scope_type,
                sw,
            )

        # Track diff BEFORE the API call so --check mode also shows what would change (GAP-3).
        self.changed_dict[0]["deleted"].extend(str(r) for r in update_resource_ids)
        self.changed_dict[0]["merged"].extend(p for _cfg, p in pending_payloads)

        create_ep = EpManageFabricResourcesPost(fabric_name=self.fabric)
        if self.nd.module.check_mode:
            self.log.info(
                "Check mode: would delete %s resource(s) and create %s resource(s) for fabric=%s",
                len(update_resource_ids),
                len(pending_payloads),
                self.fabric,
            )

            if update_resource_ids:
                remove_ep = EpManageFabricResourcesActionsRemovePost(fabric_name=self.fabric)
                remove_req = RemoveResourcesByIdsRequest(resource_ids=update_resource_ids)
                self._register_result(
                    "merge",
                    OperationType.DELETE,
                    "check mode — skipped update delete",
                    changed=True,
                    diff={"deleted": update_resource_ids},
                    verb=HttpVerbEnum.POST,
                    path=remove_ep.path,
                    payload=remove_req.to_payload(),
                )

            payloads_only = [p for _cfg, p in pending_payloads]
            batch_payload = ResourceManagerBatchRequest.model_validate({"resources": payloads_only}).to_payload()
            self._register_result(
                "merge",
                OperationType.CREATE,
                "check mode — skipped",
                changed=True,
                diff={"merged": payloads_only},
                verb=HttpVerbEnum.POST,
                path=create_ep.path,
                payload=batch_payload,
            )
            return

        if update_resource_ids:
            remove_ep = EpManageFabricResourcesActionsRemovePost(fabric_name=self.fabric)
            remove_req = RemoveResourcesByIdsRequest(resource_ids=update_resource_ids)
            self.log.info(
                "manage_merged: Removing %s existing resource(s) before replacement for fabric=%s",
                len(update_resource_ids),
                self.fabric,
            )
            api_start = time.monotonic()
            try:
                remove_resp_data = self.nd.request(remove_ep.path, remove_ep.verb, data=remove_req.to_payload())
            except Exception:
                self.log.exception(
                    "manage_merged: Update delete API call failed after %.3f second(s) (path=%s, resource_count=%s)",
                    time.monotonic() - api_start,
                    remove_ep.path,
                    len(update_resource_ids),
                )
                raise ValueError(
                    f"manage_merged: Update delete API call failed {time.monotonic() - api_start:.3f} second(s) "
                    f"(path={remove_ep.path}, resource_count={len(update_resource_ids)})"
                )
            api_elapsed = time.monotonic() - api_start
            self.log.info(
                "manage_merged: Update delete API response time %.3f second(s) (path=%s, resource_count=%s)",
                api_elapsed,
                remove_ep.path,
                len(update_resource_ids),
            )

            remove_response = RemoveResourcesByIdsResponse.from_response(remove_resp_data)
            self.log.debug(
                "manage_merged: Update delete API response parsed — %s item(s) returned",
                len(remove_response.resources),
            )
            self._validate_remove_response_for_failures(remove_response, len(update_resource_ids))

            for resp_item in remove_response.resources:
                if isinstance(resp_item, dict):
                    resp_item_data = resp_item
                else:
                    resp_item_data = resp_item.model_dump(by_alias=True, exclude_none=True)
                self.api_responses.append({"RETURN_CODE": 200, "DATA": resp_item_data})

            self._register_result(
                "merge",
                OperationType.DELETE,
                f"deleted {len(update_resource_ids)} resource(s) before update replacement",
                changed=True,
                diff={"deleted": update_resource_ids},
                verb=HttpVerbEnum.POST,
                path=remove_ep.path,
                payload=remove_req.to_payload(),
            )

        self.log.info(
            "manage_merged: Making batch API call with %s resource(s) for fabric=%s",
            len(pending_payloads),
            self.fabric,
        )

        payloads_only = [p for _cfg, p in pending_payloads]
        batch = ResourceManagerBatchRequest.model_validate({"resources": payloads_only})
        api_start = time.monotonic()
        try:
            resp_data = self.nd.request(create_ep.path, create_ep.verb, data=batch.to_payload())
        except Exception:
            self.log.exception(
                "manage_merged: Batch create API call failed after %.3f second(s) (path=%s, resource_count=%s)",
                time.monotonic() - api_start,
                create_ep.path,
                len(pending_payloads),
            )
            raise ValueError(
                f"manage_merged: Batch create API call failed {time.monotonic() - api_start:.3f} second(s)"
                f" (path={create_ep.path}, resource_count={len(pending_payloads)})"
            )
        api_elapsed = time.monotonic() - api_start
        self.log.info(
            "manage_merged: Batch create API response time %.3f second(s) (path=%s, resource_count=%s)",
            api_elapsed,
            create_ep.path,
            len(pending_payloads),
        )

        # Parse batch response.
        batch_response = ResourcesManagerBatchResponse.from_response(resp_data)
        self.log.debug(
            "manage_merged: Batch API response parsed — %s item(s) returned",
            len(batch_response.resources),
        )

        # Validate that batch response is complete and all items succeeded
        self._validate_batch_create_response_for_failures(batch_response, len(pending_payloads))

        # Build a full allocation-identity lookup for GAP-5 field validation.
        # Entity name alone is not unique: Resource Manager supports allocating
        # multiple pools to the same entity.
        cfg_by_allocation_key: dict[tuple, ResourceManagerConfigModel] = {}
        for cfg, _payload in pending_payloads:
            allocation_key = ResourceManagerDiffEngine._make_resource_key_from_resource(
                _payload,
                log=self.log,
            )
            if allocation_key is None:
                self.log.debug(
                    "manage_merged: skipping GAP-5 validation lookup for pending payload with incomplete identity "
                    "(entity_name=%s, pool_name=%s, scope_type=%s)",
                    cfg.entity_name,
                    cfg.pool_name,
                    cfg.scope_type,
                )
                continue
            cfg_by_allocation_key[allocation_key] = cfg

        for resp_item in batch_response.resources:
            if isinstance(resp_item, dict):
                resp_item_data = resp_item
                resp_item_entity_name = resp_item.get("entityName")
            else:
                resp_item_data = resp_item.model_dump(by_alias=True, exclude_none=True)
                resp_item_entity_name = resp_item.entity_name

            self.api_responses.append({"RETURN_CODE": 200, "DATA": resp_item_data})
            # GAP-5: Validate that the API response fields match what we sent.
            if resp_item_entity_name is not None:
                allocation_key = ResourceManagerDiffEngine._make_resource_key_from_resource(
                    resp_item,
                    log=self.log,
                )
                if allocation_key is None:
                    self.log.debug(
                        "manage_merged: skipping GAP-5 validation for response item with incomplete identity (entity_name=%s)",
                        resp_item_entity_name,
                    )
                    continue
                matched_cfg = cfg_by_allocation_key.get(allocation_key)
                if matched_cfg is not None:
                    ResourceManagerDiffEngine.validate_resource_api_fields(self.nd, matched_cfg, resp_item, "Resource", log=self.log)
                else:
                    self.log.debug(
                        "manage_merged: skipping GAP-5 validation for unmatched response allocation identity key=%s",
                        allocation_key,
                    )

        self.log.info(
            "manage_merged: Batch create successful — %s resource(s) created for fabric=%s",
            len(pending_payloads),
            self.fabric,
        )

        # Register the batch create with Results
        self._register_result(
            "merge",
            OperationType.CREATE,
            f"batch create successful — {len(pending_payloads)} resource(s)",
            changed=True,
            diff={"merged": [p for _cfg, p in pending_payloads]},
            verb=HttpVerbEnum.POST,
            path=create_ep.path,
            payload=batch.to_payload(),
        )

    def manage_deleted(self):
        """Delete resources that are listed in the playbook config and exist in the fabric.

        Uses ``ResourceManagerDiffEngine.compute_changes`` to identify which proposed
        resources are present in the ND fabric (``idempotent`` or ``to_update`` buckets).
        Only explicitly listed resources are deleted; unrelated existing resources are
        left untouched, matching the ND nd_rm_get_diff_deleted() behaviour.

        In check mode, records which resource IDs would be removed without issuing any
        API calls.  Otherwise, sends a batch remove POST request with the collected
        resource IDs.

        Raises:
            NDModuleError: Propagated from ``self.nd.request`` on API failure.
        """
        self.log.info(
            "manage_deleted: Processing %s config item(s) for fabric=%s",
            len(self.config),
            self.fabric,
        )

        # Use compute_changes as the canonical diff engine.
        changes = ResourceManagerDiffEngine.compute_changes(self.proposed, self.existing, log=self.log)

        # Propagate partial-match mismatch diagnostics to the output diff (GAP-7).
        self.changed_dict[0]["debugs"].extend(changes["debugs"])

        # Collect resource IDs for entries that exist in the fabric.
        # idempotent  → resource exists with the same value   → still delete it.
        # to_update   → resource exists but with a different value → still delete it.
        # to_add      → resource does not exist               → nothing to delete.
        # to_delete   → "override" bucket (unmatched existing) → ignored; deleted state
        #               only removes what is explicitly listed in the playbook config,
        #               matching ND's nd_rm_get_diff_deleted() behaviour.
        resource_ids = []
        for _cfg, _sw, existing_res in changes["idempotent"] + changes["to_update"]:
            rid = self._get_resource_id(existing_res)
            if rid is not None and rid not in resource_ids:
                self.log.debug(
                    "manage_deleted: Queuing resource ID '%s' for deletion (entity_name=%s, pool_name=%s, switch_ip=%s)",
                    rid,
                    _cfg.entity_name,
                    _cfg.pool_name,
                    _sw,
                )
                resource_ids.append(rid)
            elif rid is not None:
                self.log.debug(
                    "manage_deleted: Resource ID '%s' already queued, skipping duplicate",
                    rid,
                )
            else:
                self.log.debug(
                    "manage_deleted: Matched resource has no resource ID, skipping: %s",
                    existing_res,
                )

        if not resource_ids:
            # Nothing to delete — idempotent
            self.log.info(
                "manage_deleted: No matching resources found to delete for fabric=%s, nothing to do",
                self.fabric,
            )
            self._register_result("delete", OperationType.QUERY, "no matching resources to delete", changed=False)
            return

        self.log.info(
            "manage_deleted: Collected %s resource ID(s) to delete: %s",
            len(resource_ids),
            resource_ids,
        )

        self.changed_dict[0]["deleted"].extend(str(r) for r in resource_ids)

        if self.nd.module.check_mode:
            self.log.info(
                "Check mode: would delete %s resource(s): %s",
                len(resource_ids),
                resource_ids,
            )
            self.api_responses.append({"RETURN_CODE": 200, "DATA": {"resourceIds": resource_ids}})
            ep = EpManageFabricResourcesActionsRemovePost(fabric_name=self.fabric)
            remove_req = RemoveResourcesByIdsRequest(resource_ids=resource_ids)
            self._register_result(
                "delete",
                OperationType.DELETE,
                "check mode — skipped",
                changed=True,
                diff={"deleted": resource_ids},
                verb=HttpVerbEnum.POST,
                path=ep.path,
                payload=remove_req.to_payload(),
            )
            return

        ep = EpManageFabricResourcesActionsRemovePost(fabric_name=self.fabric)
        remove_req = RemoveResourcesByIdsRequest(resource_ids=resource_ids)
        api_start = time.monotonic()
        try:
            resp_data = self.nd.request(ep.path, ep.verb, data=remove_req.to_payload())
        except Exception:
            self.log.exception(
                "manage_deleted: Delete API call failed after %.3f second(s) (path=%s, resource_count=%s)",
                time.monotonic() - api_start,
                ep.path,
                len(resource_ids),
            )
            raise ValueError(
                f"manage_deleted: Delete API call failed {time.monotonic() - api_start:.3f} second(s) (path={ep.path}, resource_count={len(resource_ids)})"
            )
        api_elapsed = time.monotonic() - api_start
        self.log.info(
            "manage_deleted: Delete API response time %.3f second(s) (path=%s, resource_count=%s)",
            api_elapsed,
            ep.path,
            len(resource_ids),
        )

        remove_response = RemoveResourcesByIdsResponse.from_response(resp_data)

        self.log.debug(
            "manage_deleted: Delete API response parsed — %s item(s) returned",
            len(remove_response.resources),
        )

        self._validate_remove_response_for_failures(remove_response, len(resource_ids))

        for resp_item in remove_response.resources:
            if isinstance(resp_item, dict):
                resp_item_data = resp_item
            else:
                resp_item_data = resp_item.model_dump(by_alias=True, exclude_none=True)
            self.api_responses.append({"RETURN_CODE": 200, "DATA": resp_item_data})

        self.log.info(
            "manage_deleted: Successfully deleted %s resource(s): %s",
            len(resource_ids),
            resource_ids,
        )

        # Register the delete with Results
        self._register_result(
            "delete",
            OperationType.DELETE,
            f"deleted {len(resource_ids)} resource(s)",
            changed=True,
            diff={"deleted": resource_ids},
            verb=HttpVerbEnum.POST,
            path=ep.path,
            payload=remove_req.to_payload(),
        )

    def manage_gathered(self):
        """Return resources from the ND fabric, optionally filtered by config criteria.

        ``_refresh_existing_resources()`` (called by ``manage_state()``) already fetched
        and stored resource candidates in ``self._all_resources`` before this
        method is invoked:
          - No ``config``  → full paginated fabric inventory.
          - With ``config`` → API-filtered fetch via ``_build_gathered_resource_criteria()``
            (pool_name and switchId applied server-side), followed by local filtering
            for entity names and all other documented gathered criteria.

        Unfiltered gathered translates the full candidate set directly. Filtered
        gathered applies the final in-memory predicate before storing results.

        Results are stored in ``self.changed_dict[0]['gathered']`` and
        ``self.api_responses``.
        """
        config_count = len(self.config) if self.config else 0
        self.log.info(
            "manage_gathered: Gathering resources for fabric=%s, filter_count=%s",
            self.fabric,
            config_count,
        )

        if self.config:
            results = self._apply_gathered_filters()
        else:
            results = self.translate_gathered_results(self._all_resources)

        self.log.info(
            "manage_gathered: Gather complete, %s resource(s) returned for fabric=%s (filter_count=%s)",
            len(results),
            self.fabric,
            config_count,
        )
        self.api_responses.extend(results)
        self.changed_dict[0]["gathered"].extend(results)

        # Register the gathered query with Results
        ep = EpManageFabricResourcesGet(fabric_name=self.fabric)
        self._register_result("gathered", OperationType.QUERY, f"gathered {len(results)} resource(s)", changed=False, path=ep.path)

    def manage_state(self):
        """Validate input and dispatch to the appropriate state handler.

        Runs model-backed validation on the raw config and dispatches to
        ``manage_merged``, ``manage_deleted``, or ``manage_gathered`` through a
        small state handler map.
        """
        self.log.info("manage_state: Dispatching to state handler: state=%s", self.state)
        validated_configs = self._validate_input()

        if self.state != "gathered":
            self.proposed = validated_configs
            self._proposed_list = [cfg.model_dump(by_alias=True, exclude_none=True) for cfg in self.proposed]

        state_handlers = {
            "merged": self.manage_merged,
            "deleted": self.manage_deleted,
            "gathered": self.manage_gathered,
        }
        handler = state_handlers.get(self.state)
        if handler is None:
            raise ValueError("Unsupported state '{0}'".format(self.state))

        self._refresh_existing_resources(update_previous=True)
        if self.state != "gathered":
            self._align_shared_vtep_owners()

        self.log.info("manage_state: Dispatching to %s()", handler.__name__)
        handler()

        self.log.info("manage_state: State handler completed for state=%s", self.state)

    def exit_module(self):
        """Build the final module result and call ``exit_json`` to return it to Ansible.

        Uses ``NDOutput.format_with_verbosity()`` so generic module output stays
        stable and API-call metadata is exposed only under ``api_*`` keys when
        Ansible verbosity requests it.
        """
        verbosity = self.nd.module._verbosity if hasattr(self.nd.module, "_verbosity") else 0

        if self.state == "gathered":
            self.log.info(
                "exit_module: gathered state, returning %s resource(s)",
                len(self.changed_dict[0]["gathered"]),
            )
            final = self.output.format_with_verbosity(
                verbosity,
                self.results,
                changed=False,
                gathered=self.changed_dict[0]["gathered"],
            )
            self.nd.module.exit_json(**final)
            return

        changed = len(self.changed_dict[0]["merged"]) > 0 or len(self.changed_dict[0]["deleted"]) > 0

        self.log.info(
            "exit_module: merged=%s, deleted=%s, gathered=%s, changed=%s, check_mode=%s",
            len(self.changed_dict[0]["merged"]),
            len(self.changed_dict[0]["deleted"]),
            len(self.changed_dict[0]["gathered"]),
            changed,
            self.nd.module.check_mode,
        )
        self.log.debug(
            "exit_module: changed=%s reflects check_mode=%s state (check mode does NOT override changed flag)",
            changed,
            self.nd.module.check_mode,
        )

        # Re-query to capture post-operation state for current snapshot
        if not self.nd.module.check_mode and changed:
            self._refresh_existing_resources(update_previous=False)
            self._verify_shared_vtep_readback()

        final_results_data = {
            "changed": changed,
            "before": self.translate_gathered_results(self.previous, include_resource_id=True),
            "after": self.translate_gathered_results(self.existing, include_resource_id=True),
            "diff": self.changed_dict,
        }

        output_level = self.nd.params.get("output_level", "normal")
        if output_level in ("info", "debug"):
            final_results_data["proposed"] = self._proposed_list

        final = self.output.format_with_verbosity(verbosity, self.results, **final_results_data)
        self.nd.module.exit_json(**final)
