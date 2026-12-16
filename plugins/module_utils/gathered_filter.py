# Copyright: (c) 2026, Deeksha Pandey (@deekpand) <deekpand@cisco.com>

"""Generic local and server-side filtering helpers for gathered-state responses."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
from enum import Enum
import re
from typing import Any, Callable, Mapping

from ansible.module_utils.basic import AnsibleModule, _load_params
from ansible.module_utils.common.validation import check_type_dict, check_type_list, check_type_str
from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel

FieldPath = tuple[str, ...]
_MISSING = object()
_SAFE_UNQUOTED = re.compile(r"^[A-Za-z0-9_.]+$")


@dataclass(frozen=True)
class GatheredLuceneSpec:
    """Describe fields supported by an endpoint's Lucene filter.

    ``base_terms`` are included in every generated expression. ``field_map``
    maps structured Ansible config paths to controller-supported field names.
    """

    base_terms: tuple[tuple[str, Any], ...] = ()
    field_map: Mapping[FieldPath, str] = field(default_factory=dict)


def format_lucene_value(value: Any) -> str:
    """Format one value as an exact-match Lucene literal.

    Values are generated from structured module input, never accepted as raw
    Lucene syntax. Strings containing reserved punctuation or whitespace are
    quoted and escaped.
    """
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, Enum):
        value = value.value
    if isinstance(value, (int, float)):
        return str(value)

    text = str(value)
    if _SAFE_UNQUOTED.fullmatch(text):
        return text

    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def get_nested_value(data: dict[str, Any], path: FieldPath) -> Any:
    """Return a nested filter value, or an internal missing-value marker."""
    current: Any = data
    for key in path:
        if not isinstance(current, dict) or key not in current:
            return _MISSING
        current = current[key]
    return current


def build_lucene_expressions(
    filters: list[dict[str, Any]],
    spec: GatheredLuceneSpec,
) -> list[str]:
    """Build one server-side AND expression per gathered config item.

    Separate config items intentionally remain separate expressions. Callers
    can union and deduplicate their responses to preserve gathered-state OR
    semantics without relying on endpoint-specific Lucene OR support.
    """
    # TODO(4.2.1) interface-lucene-or-silently-empty
    filter_items = filters or [{}]
    expressions: list[str] = []

    for filter_item in filter_items:
        terms = [f"{field_name}:{format_lucene_value(value)}" for field_name, value in spec.base_terms]

        for config_path, api_field in spec.field_map.items():
            value = get_nested_value(filter_item, config_path)
            # False and zero are meaningful criteria and must not be skipped.
            if value is _MISSING or value in (None, ""):
                continue
            terms.append(f"{api_field}:{format_lucene_value(value)}")

        expression = " AND ".join(terms)
        if expression and expression not in expressions:
            expressions.append(expression)

    return expressions


def _find_explicit_empty_paths(value: dict[str, Any], prefix: str = "") -> list[str]:
    """Return paths whose supplied filter values are explicitly empty."""
    empty_paths: list[str] = []

    for key, item in value.items():
        path = f"{prefix}.{key}" if prefix else key
        if item is None:
            continue
        if isinstance(item, str):
            if not item.strip():
                empty_paths.append(path)
            continue
        if isinstance(item, list):
            if not item:
                empty_paths.append(path)
            continue
        if isinstance(item, dict):
            if not item:
                empty_paths.append(path)
            else:
                empty_paths.extend(_find_explicit_empty_paths(item, path))

    return empty_paths


def _contains_active_value(value: Any) -> bool:
    """Return whether a filter value contains an explicitly supplied criterion."""
    if isinstance(value, dict):
        return any(_contains_active_value(item) for item in value.values())

    if isinstance(value, list):
        return bool(value)

    # False and 0 can be meaningful filter values. Empty strings cannot match
    # valid loopback fields and are treated as absent criteria.
    return value not in (None, "")


def _extract_active_leaf_paths(data: dict[str, Any], prefix: str = "") -> set[str]:
    """Return dot-paths for every non-None, non-empty leaf value in a nested dict.

    Given a gathered filter dict (which may be nested due to Ansible's argument
    spec structure), this walks the tree and identifies which properties the user
    actually supplied a value for.

    Ansible pads all omitted suboptions with None after argument validation.
    Those Nones are not user-supplied criteria and are correctly skipped.

    Args:
        data: A (possibly nested) filter dict from the user's config item.
        prefix: Internal recursion prefix — callers should not pass this.

    Returns:
        A set of dot-path strings representing active (non-None) leaf values.

    Examples:
        >>> _extract_active_leaf_paths({"switch_ip": "10.1.1.1", "interface_name": None})
        {"switch_ip"}

        >>> _extract_active_leaf_paths({
        ...     "config_data": {"network_os": {"policy": {"vrf": "mgmt", "ip": None}}}
        ... })
        {"config_data.network_os.policy.vrf"}

        >>> _extract_active_leaf_paths({"login_id": "admin"})
        {"login_id"}

        >>> _extract_active_leaf_paths({"config_data": None})
        set()  # None at any level is skipped
    """
    paths: set[str] = set()
    for key, value in data.items():
        full_path = f"{prefix}.{key}" if prefix else key
        if isinstance(value, dict):
            paths |= _extract_active_leaf_paths(value, full_path)
        elif value not in (None, "", []):
            # False and 0 ARE active values (e.g., admin_state: false)
            paths.add(full_path)
    return paths


def _reject_conflicting_filter_aliases(
    filter_item: Mapping[str, Any],
    supported_aliases: Mapping[str, str],
    index: int,
) -> None:
    for alias, canonical in supported_aliases.items():
        if alias not in filter_item or canonical not in filter_item:
            continue

        alias_value = filter_item[alias]
        canonical_value = filter_item[canonical]
        if canonical == "tenant_name" and isinstance(alias_value, (str, int, float)) and isinstance(canonical_value, (str, int, float)):
            alias_value = check_type_str(alias_value)
            canonical_value = check_type_str(canonical_value)

        if alias_value != canonical_value:
            raise ValueError(f"Gathered filter at index {index} contains conflicting values " f"for '{canonical}' and its alias '{alias}'.")


def _normalize_supported_filter_aliases(
    filter_item: dict[str, Any],
    supported_aliases: Mapping[str, str],
    index: int,
) -> dict[str, Any]:
    """Replace supported aliases with their canonical gathered-filter keys."""
    _reject_conflicting_filter_aliases(filter_item, supported_aliases, index)

    normalized = deepcopy(filter_item)
    for alias, canonical in supported_aliases.items():
        if alias in normalized:
            alias_value = normalized.pop(alias)
            normalized.setdefault(canonical, alias_value)

    return normalized


def validate_gathered_module_aliases(
    module: AnsibleModule,
    supported_aliases: Mapping[str, str],
) -> None:
    """Reject conflicting aliases using the original Ansible arguments."""
    if module.params.get("state") != "gathered" or not module.params.get("config"):
        return

    try:
        raw_config = check_type_list(_load_params()["config"])
        for index, item in enumerate(raw_config):
            _reject_conflicting_filter_aliases(check_type_dict(item), supported_aliases, index)
    except (KeyError, TypeError):
        module.fail_json(msg="Unable to read the original gathered config.", changed=False)
    except ValueError as error:
        module.fail_json(msg=str(error), changed=False)


def _reject_unsupported_filter_properties(
    filter_item: dict[str, Any],
    supported_properties: tuple[str, ...],
    index: int,
) -> None:
    """Raise ValueError if a filter item contains properties not in the supported set.

    This is the enforcement function for the model's gathered_filter_properties
    declaration. Called once per filter item after supported aliases are normalized
    and before model-specific normalization or any API request.

    Args:
        filter_item: One filter dictionary with supported aliases converted to
        canonical property names.
        supported_properties: The model's declared tuple of allowed dot-paths.
        index: The position of this filter item in the config list (for error messages).

    Raises:
        ValueError: With a message listing unsupported properties and the full
            set of supported properties. Formatted for direct use in Ansible's
            module.fail_json(msg=...).

    Examples:
        # Passes (switch_ip is supported):
        >>> _reject_unsupported_filter_properties(
        ...     {"switch_ip": "10.1.1.1"},
        ...     ("switch_ip", "interface_name"),
        ...     index=0,
        ... )  # No error

        # Fails (extra_config is not supported):
        >>> _reject_unsupported_filter_properties(
        ...     {"config_data": {"network_os": {"policy": {"extra_config": "cli"}}}},
        ...     ("switch_ip", "interface_name", "config_data.network_os.policy.vrf"),
        ...     index=0,
        ... )
        # ValueError: "Gathered filter at index 0 contains unsupported properties:
        #   'config_data.network_os.policy.extra_config'.
        #   Supported gathered filter properties: 'switch_ip', 'interface_name', ..."
    """
    supplied_paths = _extract_active_leaf_paths(filter_item)
    supported_set = set(supported_properties)
    unsupported = sorted(supplied_paths - supported_set)
    if unsupported:
        raise ValueError(
            f"Gathered filter at index {index} contains unsupported properties: "
            f"{', '.join(repr(p) for p in unsupported)}. "
            f"Supported gathered filter properties: "
            f"{', '.join(repr(p) for p in supported_properties)}"
        )


def filter_gathered_response(
    response_data: list[dict[str, Any]],
    filters: list[dict[str, Any]],
    model_class: type[NDBaseModel],
    normalize_filter: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> list[NDBaseModel]:
    """
    Apply gathered filters to raw API objects and return validated models.

    Criteria inside one filter item use AND semantics.
    Multiple filter items use OR semantics.

    Returns validated model instances directly so callers can construct an
    NDConfigCollection without redundant from_response() calls.
    """
    # Revalidate here so direct callers receive the same property, shape, and
    # active-criterion checks as the state-machine path.
    active_filters = validate_gathered_filters(
        filters=filters,
        normalize_filter=normalize_filter,
        supported_properties=model_class.gathered_filter_properties,
        supported_aliases=model_class.gathered_filter_aliases,
    )

    filtered_models: list[NDBaseModel] = []
    seen_identifiers = set()

    for response_item in response_data:
        model = model_class.from_response(response_item)

        if active_filters:
            candidate = model.to_config()
            if not any(model_class.matches_gathered_filter(criteria, candidate) for criteria in active_filters):
                continue

        identifier = model.get_identifier_value()
        if identifier in seen_identifiers:
            continue

        seen_identifiers.add(identifier)
        filtered_models.append(model)

    return filtered_models


def validate_gathered_filters(
    filters: list[Any],
    normalize_filter: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    supported_properties: tuple[str, ...] = (),
    supported_aliases: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """
    Pre-flight validation and normalization for gathered filter items.

    Validates each filter item through a strict pipeline:

    1. Type check — the item must be a dictionary.
    2. Alias normalization — supported aliases are converted to canonical keys.
    3. Property check — every active property must be supported.
    4. Model-specific validation and normalization — field constraints are
    applied and values are converted to canonical form.
    5. Active-value check — at least one non-empty criterion must remain.
    6. Explicit-empty check — no supplied criterion may be an empty string,
    list, or mapping alongside another active criterion.

    Supported aliases are canonicalized before property validation. Unknown keys
    remain unchanged so unsupported properties are still reported to the user.

    Returns:
        A new list containing validated, canonical filter dictionaries.

    Raises:
        ValueError: If an item has an invalid shape, unsupported property, empty
            criteria, or a model-specific field-validation error.
    """
    normalized_filters: list[dict[str, Any]] = []

    for idx, filter_item in enumerate(filters):
        if not isinstance(filter_item, dict):
            raise ValueError(f"Each gathered filter item must be a dictionary, " f"got {type(filter_item).__name__} at index {idx}.")

        normalized = deepcopy(filter_item)
        if supported_aliases:
            normalized = _normalize_supported_filter_aliases(
                normalized,
                supported_aliases,
                idx,
            )
        if supported_properties:
            _reject_unsupported_filter_properties(
                normalized,
                supported_properties,
                idx,
            )
        if normalize_filter is not None:
            normalized = normalize_filter(normalized)

        if not _contains_active_value(normalized):
            raise ValueError(f"Gathered filter item at index {idx} must contain " f"at least one filtering criterion.")

        empty_paths = _find_explicit_empty_paths(normalized)
        if empty_paths:
            raise ValueError(
                f"Gathered filter item at index {idx} contains empty values for: "
                f"{', '.join(repr(path) for path in empty_paths)}. "
                "Omit unused fields instead of setting them to an empty value."
            )

        normalized_filters.append(normalized)

    return normalized_filters
