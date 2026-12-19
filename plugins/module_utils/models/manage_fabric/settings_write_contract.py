# Copyright: (c) 2026, Cisco and/or its affiliates.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Construct a fabric PUT from existing wire values without model defaults."""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.settings_write_contract_data import (
    MANAGEMENT_REQUIRED,
    PATH_GROUPS,
    VARIANTS,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.validations.manage_fabric_release_validation import (
    parse_controller_product_version,
)
from ansible_collections.cisco.nd.plugins.module_utils.utils import NO_LOG_PLACEHOLDER

# Alert suspension and energy cost have separate operations (audit decision
# DEC-03). The generic fabric PUT must not replay their returned values.
_SEPARATE_OPERATION_PATHS = frozenset({"alertSuspend", "telemetrySettings.energyManagement"})
_SETTINGS_BLOCKS = frozenset({"telemetrySettings", "externalStreamingSettings"})

# Both releases accepted, retained, and updated these fields for the four
# BGP VXLAN variants (fabric-defect-register.md, VRF Lite IPv6 findings).
_VRF_LITE_IPV6_FAMILIES = frozenset({"vxlanIbgp", "aimlVxlanIbgp", "vxlanEbgp", "aimlVxlanEbgp"})
_VRF_LITE_IPV6_FIELDS = ("management.vrfLiteIpv6SubnetRange", "management.vrfLiteIpv6SubnetTargetMask")

# These controls are returned directly inside management and replayed by the
# existing BGP fabric modules. The published PUT schemas only describe the
# nested Fabric Designer forms or omit the flat controls.
_FLAT_DESIGNER_FIELDS = (
    "management.borderCount",
    "management.breakoutSpineInterfaces",
    "management.designerUseRobotPassword",
    "management.leafCount",
    "management.spineCount",
)

_AUTHENTICATION_KEYS = {
    "bfdAuthentication": "bfdAuthenticationKey",
    "bgpAuthentication": "bgpAuthenticationKey",
    "ntpAuthEnable": "ntpAuthKey",
}
_KEYCHAIN_PAIRS = (
    ("isisAuthentication", "isisAuthenticationKey", "isisAuthUseKeyEntries", "isisKeys"),
    ("ospfAuthentication", "ospfAuthenticationKey", "ospfAuthUseKeychain", "ospfKeys"),
    ("pimHelloAuthentication", "pimHelloAuthenticationKey", "pimAuthUseKeychain", "pimKeys"),
)
_MACSEC_KEYS = {
    "macsec": ("macsecKeyString", "macsecFallbackKeyString"),
    "vrfLiteMacsec": ("vrfLiteMacsecKeyString", "vrfLiteMacsecFallbackKeyString"),
}
_SECRET_FIELDS = frozenset(
    {
        "management.fabricDesignSettings.designerPassword",
        *(f"management.{field}" for field in _AUTHENTICATION_KEYS.values()),
        *(f"management.{direct_key}" for _enabled_flag, direct_key, _keychain_flag, _entries in _KEYCHAIN_PAIRS),
        *(f"management.{entries}[].keyString" for _enabled_flag, _direct_key, _keychain_flag, entries in _KEYCHAIN_PAIRS),
        *(f"management.{field}" for keys in _MACSEC_KEYS.values() for field in keys),
    }
)


def validate_fabric_settings_scope(current: dict, product_version: str) -> tuple[str, str]:
    """Return the supported product release and standalone fabric type."""
    parsed = parse_controller_product_version(product_version)
    if parsed is None or parsed[3]:
        raise ValueError("The controller product release has no verified fabric settings write schema")
    release = ".".join(str(part) for part in parsed[:3])
    if not isinstance(current, dict):
        raise ValueError("The controller did not return a fabric configuration object")
    management = current.get("management")
    if current.get("category") != "fabric" or not isinstance(management, dict):
        raise ValueError("The selected resource must be a supported standalone fabric")
    family = management.get("type")
    if not isinstance(family, str) or (release, family) not in MANAGEMENT_REQUIRED:
        raise ValueError("The controller product release or fabric type has no verified fabric settings write schema")
    return release, family


@lru_cache(maxsize=len(VARIANTS))
def _rules_for(release: str, family: str) -> dict[str, frozenset[str]]:
    index = VARIANTS.index((release, family))
    rules = {path: frozenset(shape.split("|")) for indices, shape, paths in PATH_GROUPS if index in indices for path in paths}
    for path in _SEPARATE_OPERATION_PATHS:
        rules[path] = frozenset({"read_only"})
    # The existing fabric modules propagate the top-level name to this wire
    # field, which the controller accepts but the OpenAPI snapshots omit.
    rules["management.name"] = frozenset({"scalar"})
    if family in _VRF_LITE_IPV6_FAMILIES:
        for path in (*_VRF_LITE_IPV6_FIELDS, *_FLAT_DESIGNER_FIELDS):
            rules[path] = frozenset({"scalar"})
    return rules


def _is_available_secret(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    value = value.strip()
    return value != NO_LOG_PLACEHOLDER and value.casefold() not in {"<redacted>", "<masked>"} and set(value) != {"*"}


def _require_secret(current: dict, key: str, parent: str = "management") -> None:
    if not _is_available_secret(current.get(key)):
        raise ValueError(f"Cannot preserve {parent}.{key}: the controller did not return a usable secret")


def _enabled(value: Any) -> bool:
    """Treat an unfamiliar enablement value as active for preservation."""
    if isinstance(value, str):
        return value.strip().casefold() not in {"", "0", "disabled", "false", "off"}
    return bool(value)


def _verify_current_authentication(management: dict) -> None:
    for enabled, key in _AUTHENTICATION_KEYS.items():
        if _enabled(management.get(enabled)):
            _require_secret(management, key)
    for enabled, direct_key, use_keychain, entries in _KEYCHAIN_PAIRS:
        if _enabled(management.get(use_keychain)):
            if not management.get(entries):
                raise ValueError(f"Cannot preserve management.{entries}: the controller did not return the enabled keychain")
        elif _enabled(management.get(enabled)):
            _require_secret(management, direct_key)

        keychain = management.get(entries)
        if keychain is None:
            continue
        if not isinstance(keychain, list):
            raise ValueError(f"Cannot preserve management.{entries}: the controller returned an invalid keychain")
        for entry in keychain:
            if not isinstance(entry, dict):
                raise ValueError(f"Cannot preserve management.{entries}: the controller returned an invalid keychain entry")
            _require_secret(entry, "keyString", f"management.{entries}[]")

    for enabled, keys in _MACSEC_KEYS.items():
        if _enabled(management.get(enabled)):
            for key in keys:
                _require_secret(management, key)

    if _enabled(management.get("fabricDesigner")) and not _enabled(management.get("designerUseRobotPassword")):
        design = management.get("fabricDesignSettings")
        _require_secret(design if isinstance(design, dict) else {}, "designerPassword", "management.fabricDesignSettings")


def _copy_properties(current: dict, rules: dict[str, frozenset[str]], parent: str = "") -> dict:
    body = {}
    for key, value in current.items():
        path = f"{parent}.{key}" if parent else key
        shapes = rules.get(path)
        if shapes is None:
            raise ValueError(f"Cannot preserve {path}: it is unclassified for this fabric type and release")
        if "read_only" not in shapes:
            body[key] = _copy_value(value, rules, path, shapes)
    return body


def _copy_value(value: Any, rules: dict[str, frozenset[str]], path: str, shapes: frozenset[str]) -> Any:
    if (path in _SECRET_FIELDS or "write_only" in shapes) and value not in (None, "") and not _is_available_secret(value):
        raise ValueError(f"Cannot preserve {path}: the controller returned a masked or unusable secret")
    if isinstance(value, dict) and "object" in shapes:
        return _copy_properties(value, rules, path)
    if isinstance(value, list) and "array" in shapes:
        item_path = f"{path}[]"
        item_shapes = rules.get(item_path, frozenset())
        if "read_only" in item_shapes:
            raise ValueError(f"Cannot preserve {path}: its elements are not writable")
        return [_copy_value(item, rules, item_path, item_shapes) for item in value]
    if isinstance(value, (str, bool, int, float)) and "scalar" in shapes:
        return value
    if value is None and "null" in shapes:
        return None
    raise ValueError(f"Cannot preserve {path}: the controller returned an incompatible value shape")


def build_preserved_fabric_payload(current: dict, product_version: str) -> dict:
    """Project the raw current fabric onto its writable contract, or refuse the PUT."""
    release, family = validate_fabric_settings_scope(current, product_version)
    if not isinstance(current.get("name"), str) or not current["name"]:
        raise ValueError("Cannot preserve name: the controller did not return the fabric name")
    management = current["management"]
    if "name" in management and management["name"] != current["name"]:
        raise ValueError("Cannot preserve management.name: it differs from the fabric name")
    for field in MANAGEMENT_REQUIRED[release, family]:
        if management.get(field) in (None, ""):
            raise ValueError(f"Cannot preserve management.{field}: the controller did not return a required field")
    if family == "vxlanCampus" and "iosXeLeafFreeform" in management:
        # ND rejected supplied values on both observed builds (CAMP-01).
        raise ValueError("Cannot preserve management.iosXeLeafFreeform: this release rejects it in a fabric PUT")
    _verify_current_authentication(management)
    return _copy_properties(current, _rules_for(release, family))


def project_current_settings_block(current: dict, product_version: str, settings_key: str) -> dict:
    """Copy one writable settings block without requiring the rest of the fabric to be replayable."""
    release, family = validate_fabric_settings_scope(current, product_version)
    if settings_key not in _SETTINGS_BLOCKS:
        raise ValueError("Unknown fabric settings block")
    if settings_key not in current:
        return {}
    rules = _rules_for(release, family)
    return _copy_value(current[settings_key], rules, settings_key, rules[settings_key])
