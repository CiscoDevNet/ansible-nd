# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Reusable fabric context for pre-flight validation and switch resolution.

Provides `FabricContext`, a lazy-loaded cache of fabric metadata and switch mappings
that orchestrators use to validate preconditions before CRUD operations.

Uses the `/api/v1/manage/fabrics/{fabric_name}/summary` endpoint to verify fabric existence and read
the `local` and `fabricStatus` fields used by the pre-flight checks.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import Enum
from typing import Any, Literal

from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics import EpManageFabricsGet, EpManageFabricsSummaryGet
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_switches import EpManageSwitchesListGet
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum, PlatformType
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend


class _Sentinel(Enum):
    """
    # Summary

    Single-member enum used as a typed "not yet fetched" sentinel for lazily-cached values whose fetched value may
    legitimately be `None`.

    A plain `object()` sentinel cannot be narrowed by a type checker, which forces the cached attribute to be typed
    `object` and leaks that type into every read. Declaring the sentinel as a single-member `Enum` lets it be spelled
    `Literal[_Sentinel.UNSET]` in a union, so `is _Sentinel.UNSET` narrows the attribute to its real type.

    Kept module-private: promote to a shared module if a second consumer needs it.

    ## Raises

    None
    """

    UNSET = 0


class FabricContext:  # pylint: disable=too-many-instance-attributes
    """
    # Summary

    Cached fabric metadata with pre-flight validation for fabric-level orchestrators.

    Lazily fetches fabric summary and switch inventory on first access.

    Provides `validate_for_read` for operations that require an existing, locally
    owned fabric, and `validate_for_mutation` for operations that additionally
    require deployment freeze to be disabled. Both methods reuse the cached fabric
    summary and raise `RuntimeError` with a clear message when their prerequisites
    are not satisfied.

    ## Raises

    ### RuntimeError

    - Via `validate_for_read` if the fabric does not exist or is owned by another
      controller.
    - Via `validate_for_mutation` if the read prerequisites fail or deployment
      freeze is enabled.
    - Via `get_switch_id` if no switch matches the given management IP.
    - Via `get_switch_ip` if no switch matches the given switch ID.
    - Via `get_platform_type` if no switch matches the given management IP.
    - Via `fabric_summary` if the summary payload carries an embedded `code` error key.
    - Via `fabric_details` if the fabric details request fails or its payload carries an embedded `code` error key.
    - Via the `switches` / `switch_map` accessors if the fabric does not exist.
    - Via the `switches` / `switch_map` accessors if the switches payload carries an embedded `code` error key.
    - Via the `switches` / `switch_map` accessors if the switch inventory has an invalid body.
    """

    def __init__(self, rest_send: RestSend, fabric_name: str):
        """
        # Summary

        Initialize `FabricContext` with a `RestSend` instance and fabric name. Metadata is not fetched until needed.

        ## Raises

        None
        """
        self._rest_send = rest_send
        self._fabric_name = fabric_name
        # `_Sentinel.UNSET` distinguishes "not yet fetched" from "fetched but the fabric does not exist" (None).
        self._fabric_summary: dict | None | Literal[_Sentinel.UNSET] = _Sentinel.UNSET
        # Same tri-state as `_fabric_summary`: `_Sentinel.UNSET` is "not yet fetched", `None` is "fetched, the fabric does not exist".
        self._fabric_details: dict | None | Literal[_Sentinel.UNSET] = _Sentinel.UNSET
        self._switches: list[dict] | None = None
        self._switch_map: dict[str, str] | None = None
        self._switch_map_by_id: dict[str, str] | None = None
        self._platform_map: dict[str, PlatformType | None] | None = None
        self._switch_records_by_id: dict[str, dict] | None = None

    def _fabric_not_found_message(self) -> str:
        """
        # Summary

        Return the standard user-facing "fabric not found" message for this context's fabric name. Shared by
        `validate_for_mutation` and `_load_switch_maps` so both surface identical wording.

        ## Raises

        None
        """
        return f"Fabric '{self._fabric_name}' not found. Verify the fabric name and ensure you are targeting the correct ND node."

    def _query_get(self, path: str) -> Any:
        """
        # Summary

        Issue a GET request via `RestSend` and return the `DATA` body from the response. Returns `{}` on HTTP 404.

        ## Raises

        ### RuntimeError

        - If the request fails with any non-success status other than 404.
        """
        self._rest_send.path = path
        self._rest_send.verb = HttpVerbEnum.GET
        self._rest_send.commit()
        if self._rest_send.return_code == 404:
            return {}
        if not self._rest_send.success:
            raise RuntimeError(f"GET {path} failed {self._rest_send.error_summary}")
        return self._rest_send.response_current.get("DATA", {})

    @property
    def fabric_name(self) -> str:
        """
        # Summary

        Return the fabric name this context was created for.

        ## Raises

        None
        """
        return self._fabric_name

    @property
    def fabric_summary(self) -> dict | None:
        """
        # Summary

        Return the cached fabric detail dict, fetching it from the `/api/v1/manage/fabrics/{fabric_name}/summary` endpoint on first access.

        Returns `None` if the fabric does not exist.

        Fails closed: ND signals some errors by embedding `{"code": <N>, "message": "<reason>"}` in an otherwise-successful
        response body. Rather than accept such a payload as a valid summary (which would let every `validate_for_mutation`
        check default open), a payload carrying a `code` key is rejected with `RuntimeError`.

        ## Raises

        ### RuntimeError

        - If the summary payload carries an embedded `code` error key instead of a fabric summary.
        """
        if self._fabric_summary is _Sentinel.UNSET:
            ep = EpManageFabricsSummaryGet()
            ep.fabric_name = self._fabric_name
            result = self._query_get(ep.path)
            if result and "code" in result:
                raise RuntimeError(f"GET {ep.path} returned an embedded error instead of a fabric summary: {result.get('message', result)}")
            self._fabric_summary = result if result else None
        return self._fabric_summary

    @property
    def fabric_details(self) -> dict | None:
        """
        # Summary

        Return the cached full fabric body, fetching it from the `/api/v1/manage/fabrics/{fabric_name}` endpoint on first access. Unlike
        `fabric_summary`, whose `management` object carries only a handful of keys, this body holds every fabric setting (for example
        `management.mplsHandoff`). It is fetched only by callers that need a setting the summary lacks.

        Returns `None` if the fabric does not exist.

        Fails closed like `fabric_summary`: a payload carrying an embedded `code` key is rejected with `RuntimeError`.

        ## Raises

        ### RuntimeError

        - If the request fails with any non-success status other than 404.
        - If the payload carries an embedded `code` error key instead of the fabric body.
        """
        if self._fabric_details is _Sentinel.UNSET:
            ep = EpManageFabricsGet()
            ep.fabric_name = self._fabric_name
            result = self._query_get(ep.path)
            if result and "code" in result:
                raise RuntimeError(f"GET {ep.path} returned an embedded error instead of fabric details: {result.get('message', result)}")
            self._fabric_details = result if result else None
        return self._fabric_details

    def fabric_exists(self) -> bool:
        """
        # Summary

        Check whether the fabric exists (on any ND node in the cluster).

        ## Raises

        ### RuntimeError

        - If the summary payload carries an embedded `code` error key instead of a fabric summary (via `fabric_summary`).
        """
        return self.fabric_summary is not None

    def fabric_is_local(self) -> bool:
        """
        # Summary

        Check whether the fabric is owned by the controller this `RestSend` is logged in to.

        Reads the `local` boolean from the cached `fabric_summary`. In a multi-controller cluster, the same fabric is
        visible from every node but mutations must be issued against its owning controller — `local: false` means we
        are connected to a non-owner. If the field is absent (single-controller setups or older API variants), this
        method assumes the fabric is local rather than blocking valid operations.

        Returns `False` if the fabric does not exist.

        ## Raises

        ### RuntimeError

        - If the summary payload carries an embedded `code` error key instead of a fabric summary (via `fabric_summary`).
        """
        summary = self.fabric_summary
        if summary is None:
            return False
        return bool(summary.get("local", True))

    def fabric_is_deployment_frozen(self) -> bool:
        """
        # Summary

        Check whether the fabric is in deployment freeze mode. When deployment freeze is enabled, configuration changes cannot be
        deployed from the controller to switches.

        Reads `fabricStatus` from the cached `fabric_summary` (`"frozen"` -> True, `"default"` -> False). The dedicated
        `/api/v1/manage/fabrics/{fabric_name}/deploymentFreeze` endpoint carries the same information but is reserved for
        callers that need a focused query or a corresponding PUT (e.g. a future `nd_fabric_deployment_freeze` module).

        Returns `False` if the fabric does not exist (the fabric-existence error is surfaced separately by `validate_for_mutation`).

        ## Raises

        ### RuntimeError

        - If the summary payload carries an embedded `code` error key instead of a fabric summary (via `fabric_summary`).
        """
        summary = self.fabric_summary
        if summary is None:
            return False
        return summary.get("fabricStatus") == "frozen"

    def invalidate(self) -> None:
        """
        # Summary

        Drop all cached state so the next access to `fabric_summary`, `fabric_details`, `switches`, switch lookup, platform type, or
        switch synchronization status re-fetches from the API. Useful after a mutation that should be reflected on subsequent reads.

        ## Raises

        None
        """
        self._fabric_summary = _Sentinel.UNSET
        self._fabric_details = _Sentinel.UNSET
        self._switches = None
        self._switch_map = None
        self._switch_map_by_id = None
        self._platform_map = None
        self._switch_records_by_id = None

    def _load_switch_maps(self) -> None:
        """
        # Summary

        Fetch the fabric switch inventory once, retain the raw switch records, and populate the IP-keyed and ID-keyed
        lookup maps, plus the IP-keyed `platformType` index that `get_platform_type` reads in O(1) (PR #558 review).

        Fails closed on a nonexistent fabric: the switches endpoint returns HTTP 404 when the parent fabric is absent.
        `_query_get` maps that 404 to an empty dict, which would otherwise yield empty maps and surface a misleading
        "switch not found" error downstream. Instead, a 404 here is confirmed against `fabric_summary` and re-raised as a
        clear "fabric not found" error, matching `validate_for_mutation`.

        ## Raises

        ### RuntimeError

        - If the switches API query fails.
        - If the fabric does not exist (switches GET 404 confirmed by an absent `fabric_summary`).
        - If the switches payload carries an embedded `code` error key instead of switch inventory.
        - If the switches payload is not a list of records or an object containing a list of records.
        """
        if self._switch_map is not None:
            # Some injected/shared contexts predate the platform index and carry only the two identity maps. Treat their platform
            # evidence as unknown rather than asserting: unknown is already the documented safe no-mismatch result.
            if self._platform_map is None:
                self._platform_map = {switch_ip: None for switch_ip in self._switch_map}
            return
        ep = EpManageSwitchesListGet()
        ep.fabric_name = self._fabric_name
        result = self._query_get(ep.path)
        # Not an ND deviation (no TODO/vault note): ND correctly returns 404 for a missing fabric. `_query_get` swallows
        # that 404 into `{}`, so we confirm against `fabric_summary` and raise the fabric-level error here rather than
        # letting an empty switch map surface a misleading "switch not found" downstream (issue #399).
        if self._rest_send.return_code == 404 and not self.fabric_exists():
            raise RuntimeError(self._fabric_not_found_message())
        if isinstance(result, list):
            switches = result
        elif isinstance(result, dict):
            if "code" in result:
                raise RuntimeError(f"GET {ep.path} returned an embedded error instead of switch inventory: {result.get('message', result)}")
            switches = result.get("switches")
            if switches is None:
                switches = []
        elif result is None:
            switches = []
        else:
            raise RuntimeError(f"GET {ep.path} returned an invalid switch inventory response")
        if not isinstance(switches, list) or any(not isinstance(sw, dict) for sw in switches):
            raise RuntimeError(f"GET {ep.path} returned an invalid switch inventory response")
        self._switches = switches
        self._switch_map = {sw["fabricManagementIp"]: sw["switchId"] for sw in switches if sw.get("fabricManagementIp") and sw.get("switchId")}
        self._switch_map_by_id = {sw["switchId"]: sw["fabricManagementIp"] for sw in switches if sw.get("switchId") and sw.get("fabricManagementIp")}
        self._platform_map = {
            sw["fabricManagementIp"]: self._parse_platform_type((sw.get("additionalData") or {}).get("platformType"))
            for sw in switches
            if sw.get("fabricManagementIp") and sw.get("switchId")
        }
        self._switch_records_by_id = {sw["switchId"]: sw for sw in switches if sw.get("switchId")}

    @staticmethod
    def _parse_platform_type(raw: object) -> PlatformType | None:
        """
        # Summary

        Coerce a raw `additionalData.platformType` value to a `PlatformType`, or `None` when it is absent or a value newer than the enum.

        ## Raises

        None
        """
        try:
            return PlatformType(raw)
        except ValueError:
            return None

    @property
    def switches(self) -> list[dict]:
        """
        # Summary

        Return the raw switch records as returned by the ND Manage Switches API for this fabric.

        Fetches the switch inventory on first access and caches it. Retaining the full records (rather than only the
        derived lookup maps) lets callers read per-switch attributes such as `platformType` without a second API call.

        A shallow copy of the cached list is returned so a caller appending to or removing from it cannot corrupt the
        cache or desync it from `switch_map` / `switch_map_by_id` (the per-record dicts are still shared references).

        ## Raises

        ### RuntimeError

        - If the switches API query fails.
        - If the fabric does not exist.
        - If the switches payload carries an embedded `code` error key instead of switch inventory.
        """
        self._load_switch_maps()
        if self._switches is None:
            raise AssertionError("switches is None after _load_switch_maps()")
        return list(self._switches)

    @property
    def switch_map(self) -> dict[str, str]:
        """
        # Summary

        Return a cached mapping of `fabricManagementIp` to `switchId` for all switches in the fabric.

        Fetches all switches from the ND Manage Switches API on first access and caches the result.

        ## Raises

        ### RuntimeError

        - If the switches API query fails.
        - If the fabric does not exist.
        - If the switches payload carries an embedded `code` error key instead of switch inventory.
        """
        self._load_switch_maps()
        if self._switch_map is None:
            raise AssertionError("switch_map is None after _load_switch_maps()")
        return self._switch_map

    @property
    def switch_map_by_id(self) -> dict[str, str]:
        """
        # Summary

        Return a cached mapping of `switchId` to `fabricManagementIp` for all switches in the fabric.

        Fetches all switches from the ND Manage Switches API on first access and caches the result alongside `switch_map`.

        ## Raises

        ### RuntimeError

        - If the switches API query fails.
        - If the fabric does not exist.
        - If the switches payload carries an embedded `code` error key instead of switch inventory.
        """
        self._load_switch_maps()
        if self._switch_map_by_id is None:
            raise AssertionError("switch_map_by_id is None after _load_switch_maps()")
        return self._switch_map_by_id

    def get_switch_id(self, switch_ip: str) -> str:
        """
        # Summary

        Resolve a switch management IP address to its `switchId` via the cached switch map.

        ## Raises

        ### RuntimeError

        - If no switch matches the given IP in the fabric.
        """
        try:
            return self.switch_map[switch_ip]
        except KeyError as e:
            raise RuntimeError(f"No switch found with fabricManagementIp '{switch_ip}' in fabric '{self._fabric_name}'.") from e

    def get_switch_ip(self, switch_id: str) -> str:
        """
        # Summary

        Resolve a `switchId` (serial number) to its `fabricManagementIp` via the cached switch map.

        ## Raises

        ### RuntimeError

        - If no switch matches the given switch ID in the fabric.
        """
        try:
            return self.switch_map_by_id[switch_id]
        except KeyError as e:
            raise RuntimeError(f"No switch found with switchId '{switch_id}' in fabric '{self._fabric_name}'.") from e

    def get_platform_type(self, switch_ip: str) -> PlatformType | None:
        """
        # Summary

        Resolve a switch management IP address to its `platformType` (as a `PlatformType`) via the IP-keyed index built from the cached
        switch inventory, so a per-interface lookup is O(1) and never rescans the switch list. Callers use this to verify the requested
        `network_os_type` against the switch's actual platform before any write (`NDBaseInterfaceOrchestrator._check_platform_match`).

        Returns `None` when the switch exists in the fabric but reports no recognizable `platformType` (the field is
        nested under a `oneOf` variant and may be absent, or ND may report a value newer than `PlatformType`).

        ## Raises

        ### RuntimeError

        - If no switch matches the given IP in the fabric.
        """
        self._load_switch_maps()
        if self._platform_map is None:
            raise AssertionError("platform map is None after _load_switch_maps()")
        if switch_ip not in self._platform_map:
            raise RuntimeError(f"No switch found with fabricManagementIp '{switch_ip}' in fabric '{self._fabric_name}'.")
        return self._platform_map[switch_ip]

    def get_switch_record(self, switch_id: str) -> Mapping | None:
        """Return switch details from the inventory already loaded by identity resolution."""
        if self._switch_records_by_id is None:
            return None
        return self._switch_records_by_id.get(switch_id)

    def get_cached_fabric_type(self) -> str | None:
        """Read the fabric type from metadata already fetched by this operation."""
        for record in (self._fabric_details, self._fabric_summary):
            management = record.get("management") if isinstance(record, Mapping) else None
            fabric_type = management.get("type") if isinstance(management, Mapping) else None
            if isinstance(fabric_type, str):
                return fabric_type
        return None

    @staticmethod
    def _normalize_config_sync_status(value: object) -> bool | None:
        """Normalize controller switch synchronization spellings to true, false, or unknown."""
        if not isinstance(value, str):
            return None
        normalized = "".join(character for character in value.casefold() if character.isalnum())
        if normalized in {"insync", "synced", "synchronized", "synchronised"}:
            return True
        if normalized in {"outofsync", "notsync", "notsynced", "notsynchronized", "notsynchronised", "pending"}:
            return False
        return None

    def get_switch_role(self, switch_id: str) -> str | None:
        """
        # Summary

        Return the `switchRole` of the switch with the given `switchId`, or `None` when the switch is unknown, its record carries no
        string role, or this context holds identity maps without switch records. Reuses the switch inventory already loaded for IP/ID
        resolution and does not issue a separate request.

        ## Raises

        ### RuntimeError

        - If the switches API query fails.
        """
        self._load_switch_maps()
        if self._switch_records_by_id is None:
            return None
        record = self._switch_records_by_id.get(switch_id)
        if not isinstance(record, Mapping):
            return None
        role = record.get("switchRole")
        return role if isinstance(role, str) else None

    def switch_config_in_sync(self, switch_id: str) -> bool | None:
        """
        # Summary

        Return the cached switch configuration synchronization state.

        The Manage Switches inventory commonly reports `configSyncStatus` under `additionalData`, with some API
        variants returning it at the top level. `True` means explicitly synchronized, `False` means explicitly
        out of sync or pending, and `None` means the controller omitted or returned an unrecognized status. This
        method reuses the switch inventory already loaded for IP/ID resolution and does not issue a separate request.

        ## Raises

        ### RuntimeError

        - If the switches API query fails.
        """
        self._load_switch_maps()
        if self._switch_records_by_id is None:
            raise AssertionError("switch records are None after _load_switch_maps()")
        record = self._switch_records_by_id.get(switch_id)
        if not isinstance(record, Mapping):
            return None
        additional_data = record.get("additionalData")
        containers = (additional_data, record)
        for container in containers:
            if not isinstance(container, Mapping):
                continue
            normalized = self._normalize_config_sync_status(container.get("configSyncStatus"))
            if normalized is not None:
                return normalized
        return None

    def validate_for_read(self) -> None:
        """
        # Summary

        Run pre-flight checks required before reading resources from this fabric.
        Raises `RuntimeError` with a clear, actionable message on the first failing
        check.

        Deployment freeze is deliberately not checked here. Freeze prevents
        configuration changes from reaching switches; it does not prevent reading
        existing controller configuration.

        ## Checks

        1. Fabric exists on a node in the cluster.
        2. Fabric is owned by the controller this `RestSend` is connected to.

        ## Raises

        ### RuntimeError

        - If the fabric does not exist.
        - If the fabric is owned by a different controller in the cluster.
        """
        if not self.fabric_exists():
            raise RuntimeError(self._fabric_not_found_message())

        if not self.fabric_is_local():
            raise RuntimeError(
                f"Fabric '{self._fabric_name}' is owned by a different controller "
                "in this cluster. Connect to the controller that owns this fabric "
                "before retrying."
            )

    def validate_for_mutation(self) -> None:
        """
        # Summary

        Run pre-flight checks required before modifying resources in this fabric. Raises `RuntimeError` with a clear,
        actionable message on the first failing check.

        ## Checks

        1. Fabric exists (on any node in the cluster).
        2. Fabric is owned by the controller this `RestSend` is connected to.
        3. Fabric is not in deployment freeze mode.

        ## Raises

        ### RuntimeError

        - If the fabric does not exist.
        - If the fabric is owned by a different controller in the cluster.
        - If the fabric is in deployment freeze mode.
        """
        self.validate_for_read()
        if self.fabric_is_deployment_frozen():
            raise RuntimeError(
                f"Fabric '{self._fabric_name}' is in deployment freeze mode. "
                "Configuration changes cannot be deployed to switches while "
                "deployment freeze is enabled. Disable deployment freeze on the "
                "fabric before retrying."
            )
