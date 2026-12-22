# Copyright: (c) 2026, Cisco Systems, Inc.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Mask explicitly identified fields before exposing structured data."""

from __future__ import annotations

import ast
import base64
import json
import re
from copy import deepcopy
from typing import Any, Iterable

from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import BaseModel


MASK = "********"

_SECRET_FIELD_NAMES = (
    "password",
    "secret",
    "api_key",
    "token",
    "jwttoken",
    "authorization",
    "cookie",
    "x-nd-apikey",
    "bgp_passwd_encrypt_secret",
    "discovery_password",
    "switch_password",
    "site_password",
    "proxy_password",
    "login_password",
    "encryption_key",
    "ntp_key",
    "bgp_password",
    "md5_authentication_key",
    "ospf_authentication_key",
    "bgp_authentication_key",
    "bfd_authentication_key",
    "pim_hello_authentication_key",
    "isis_authentication_key",
    "macsec_key_string",
    "macsec_fallback_key_string",
    "vrf_lite_macsec_key_string",
    "vrf_lite_macsec_fallback_key_string",
    "multisite_inter_connect_bgp_key",
    "cloud_sec_key",
    "user_password",
    "user_passwd",
    "auth_key",
    "ebgp_password",
    "default_vrf_ebgp_neighbor_password",
    "macsec_primary_key_string",
)


def _wire_name(name: str) -> str:
    first, *rest = name.split("_")
    return first + "".join(part.capitalize() for part in rest)


_SECRET_FIELD_ALIASES = {
    "password": "password",
    "discovery_password": "discoveryPassword",
    "switch_password": "switchPassword",
    "bgp_password": "bgpPassword",
    "md5_authentication_key": "md5AuthenticationKey",
    "ospf_authentication_key": "ospfAuthenticationKey",
    "bgp_authentication_key": "bgpAuthenticationKey",
    "bfd_authentication_key": "bfdAuthenticationKey",
    "pim_hello_authentication_key": "pimHelloAuthenticationKey",
    "isis_authentication_key": "isisAuthenticationKey",
    "macsec_key_string": "macsecKeyString",
    "macsec_fallback_key_string": "macsecFallbackKeyString",
    "vrf_lite_macsec_key_string": "vrfLiteMacsecKeyString",
    "vrf_lite_macsec_fallback_key_string": "vrfLiteMacsecFallbackKeyString",
    "user_password": "password",
    "auth_key": "authKey",
    "ebgp_password": "ebgpPassword",
    "default_vrf_ebgp_neighbor_password": "defaultVrfEbgpNeighborPassword",
}

LOG_SECRET_FIELDS = frozenset(
    name
    for field in _SECRET_FIELD_NAMES
    for name in (field, _wire_name(field), _SECRET_FIELD_ALIASES.get(field, field), field.upper())
) | frozenset({"Authorization", "Cookie", "X-Nd-Apikey"})

_INLINE_SECRET = re.compile(
    r"""(?P<prefix>["'](?P<key>%s)["']\s*:\s*)(?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|-?\d+(?:\.\d+)?)"""
    % "|".join(re.escape(field) for field in sorted(LOG_SECRET_FIELDS, key=len, reverse=True)),
    re.IGNORECASE,
)

_FREEFORM_FIELDS = frozenset(
    name
    for field in (
        "extra_config",
        "extra_config_aaa",
        "extra_config_leaf",
        "extra_config_spine",
        "extra_config_tor",
        "extra_config_intra_fabric_links",
        "extra_config_nxos_bootstrap",
        "extra_config_xe_bootstrap",
        "extra_config_fabric",
        "extra_config_xe_spine",
        "extra_config_xe_intra_fabric_links",
        "extra_config_bootstrap_nxos_border_gateway",
        "extra_config_nxos_border_gateway",
        "extra_config_nxos_intra_fabric_links",
        "pre_interface_config_leaf",
        "pre_interface_config_spine",
        "pre_interface_config_tor",
        "ios_xe_leaf_freeform",
        "freeform_config",
        "template_inputs",
        "peer1_port_channel_configuration",
        "peer2_port_channel_configuration",
        "switch_domain_config",
        "peer_switch_domain_config",
        "switch_po_config",
        "peer_switch_po_config",
    )
    for name in (field, _wire_name(field))
)

# Only recognize these common CLI forms; arbitrary commands cannot be parsed
# reliably without their template or device-specific grammar.
_CLI_SECRET = re.compile(
    r"""(?im)(?P<prefix>^[ \t]*(?:(?:(?:username[ \t]+\S+[ \t]+|enable[ \t]+)"""
    r"""(?:password|secret)|neighbor[ \t]+\S+[ \t]+password|(?:ip[ \t]+ospf[ \t]+)?authentication-key|"""
    r"""key-string|password|secret)[ \t]+(?:(?:0|3|5|6|7|8|9)[ \t]+)?|"""
    r"""snmp-server[ \t]+community[ \t]+))(?P<value>"[^"\r\n]*"|'[^'\r\n]*'|[^\s\r\n]+)"""
)


def mask_sensitive_fields(data: Any, fields: Iterable[str], mask: str = MASK) -> Any:
    """Return a masked copy of JSON-compatible data, including nested JSON strings.

    Field names are exact matches. None is preserved, while any other value
    of a matching field is replaced, regardless of its type. Pydantic models
    are returned as dictionaries with their Python field names. To use aliases,
    pass a model's ``model_dump(by_alias=True)`` instead.
    """
    if not isinstance(mask, str) or not mask:
        raise ValueError("mask must be a non-empty string")
    keys = frozenset(fields)

    def visit(value: Any) -> Any:
        if isinstance(value, BaseModel):
            return visit(value.model_dump())
        if isinstance(value, dict):
            return {key: (mask if item is not None else None) if key in keys else visit(item) for key, item in value.items()}
        if isinstance(value, list):
            return [visit(item) for item in value]
        if isinstance(value, str) and value.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(value)
            except json.JSONDecodeError:
                return value
            if isinstance(parsed, (dict, list)):
                masked = visit(parsed)
                if masked != parsed:
                    return json.dumps(masked)
        return deepcopy(value)

    return visit(data)


def collect_sensitive_values(data: Any, fields: Iterable[str]) -> set[str]:
    """Collect scalar secret values for value-based masking of error text."""
    keys = frozenset(fields)
    folded_keys = {key.casefold() for key in keys}
    values: set[str] = set()

    def collect(value: Any) -> None:
        if isinstance(value, BaseModel):
            collect(value.model_dump())
        elif isinstance(value, dict):
            for key, item in value.items():
                if key in keys and isinstance(item, (str, int)) and not isinstance(item, bool):
                    if str(item):
                        values.add(str(item))
                else:
                    collect(item)
        elif isinstance(value, list):
            for item in value:
                collect(item)
        elif isinstance(value, str):
            if value.lstrip().startswith(("{", "[")):
                try:
                    collect(json.loads(value))
                except json.JSONDecodeError:
                    pass
            for match in _INLINE_SECRET.finditer(value):
                if match.group("key").casefold() not in folded_keys:
                    continue
                try:
                    secret = ast.literal_eval(match.group("value"))
                except (ValueError, SyntaxError):
                    continue
                if isinstance(secret, (str, int, float)) and not isinstance(secret, bool) and str(secret):
                    values.add(str(secret))

    collect(data)
    return values


def _walk_freeform(data: Any, *, active: bool = False, values: set[str] | None = None) -> Any:
    if isinstance(data, BaseModel):
        return _walk_freeform(data.model_dump(), active=active, values=values)
    if isinstance(data, dict):
        return {key: _walk_freeform(value, active=active or key in _FREEFORM_FIELDS, values=values) for key, value in data.items()}
    if isinstance(data, list):
        return [_walk_freeform(value, active=active, values=values) for value in data]
    if isinstance(data, str):
        if data.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(data)
            except json.JSONDecodeError:
                pass
            else:
                if isinstance(parsed, (dict, list)):
                    masked = _walk_freeform(parsed, active=active, values=values)
                    if masked != parsed:
                        return json.dumps(masked)
        if active:

            def replace(match: re.Match) -> str:
                value = match.group("value")
                if values is not None:
                    values.add(value.strip("\"'"))
                return match.group("prefix") + MASK

            return _CLI_SECRET.sub(replace, data)
    return data


def _walk_ntp_keys(data: Any, *, in_ntp_config: bool = False, key_entries: bool = False, values: set[str] | None = None) -> Any:
    if isinstance(data, BaseModel):
        return _walk_ntp_keys(data.model_dump(), in_ntp_config=in_ntp_config, key_entries=key_entries, values=values)
    if isinstance(data, dict):
        result = {}
        for key, value in data.items():
            if key_entries and key == "key" and value is not None:
                if values is not None and isinstance(value, (str, int)) and not isinstance(value, bool):
                    values.add(str(value))
                result[key] = MASK
            else:
                result[key] = _walk_ntp_keys(
                    value,
                    in_ntp_config=key in ("ntp_config", "ntpConfig"),
                    key_entries=in_ntp_config and key == "keys",
                    values=values,
                )
        return result
    if isinstance(data, list):
        return [_walk_ntp_keys(item, in_ntp_config=in_ntp_config, key_entries=key_entries, values=values) for item in data]
    if isinstance(data, str) and data.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError:
            pass
        else:
            if isinstance(parsed, (dict, list)):
                masked = _walk_ntp_keys(parsed, in_ntp_config=in_ntp_config, key_entries=key_entries, values=values)
                if masked != parsed:
                    return json.dumps(masked)
    return data


def collect_log_secret_values(data: Any) -> set[str]:
    """Collect registered fields and recognizable secrets in free-form CLI."""
    values = collect_sensitive_values(data, LOG_SECRET_FIELDS)
    _walk_freeform(data, values=values)
    _walk_ntp_keys(data, values=values)

    def collect_encoded_credentials(value: Any) -> None:
        if isinstance(value, BaseModel):
            collect_encoded_credentials(value.model_dump())
        elif isinstance(value, dict):
            site_password = value.get("site_password")
            if isinstance(site_password, str) and site_password:
                values.add(base64.b64encode(site_password.encode("utf-8")).decode("ascii"))
            clusters = value.get("clusters")
            if isinstance(clusters, list):
                for cluster in clusters:
                    if isinstance(cluster, dict) and isinstance(cluster.get("password"), str) and cluster["password"]:
                        values.add(base64.b64encode(cluster["password"].encode("utf-8")).decode("ascii"))
            for item in value.values():
                collect_encoded_credentials(item)
        elif isinstance(value, list):
            for item in value:
                collect_encoded_credentials(item)

    collect_encoded_credentials(data)
    values.discard("")
    return values


def _mask_values(data: Any, values: set[str]) -> Any:
    if isinstance(data, dict):
        return {key: _mask_values(value, values) for key, value in data.items()}
    if isinstance(data, list):
        return [_mask_values(value, values) for value in data]
    if isinstance(data, str):
        data = _INLINE_SECRET.sub(lambda match: match.group("prefix") + '"' + MASK + '"', data)
        for value in sorted(values, key=len, reverse=True):
            data = data.replace(value, MASK)
    return data


def mask_log_fields(data: Any, *sources: Any) -> Any:
    """Mask registered fields and known values in shared structured logs."""
    values = collect_log_secret_values(data)
    for source in sources:
        values.update(collect_log_secret_values(source))
    return _mask_values(_walk_ntp_keys(_walk_freeform(mask_sensitive_fields(data, LOG_SECRET_FIELDS))), values)


def mask_log_error(message: str, data: Any) -> str:
    """Remove registered secret values from errors associated with a request."""
    return mask_log_fields(message, data)
