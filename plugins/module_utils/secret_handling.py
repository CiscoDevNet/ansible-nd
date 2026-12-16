# Copyright: (c) 2026, Cisco Systems, Inc.
#
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared policy for modeled secrets and sensitive free-form containers."""

from __future__ import absolute_import, division, print_function

import re
from typing import Any, Collection

NO_LOG_PLACEHOLDER = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"

_CREDENTIAL_KEY = re.compile(
    r"password|passwd|passphrase|secret|psk|token|auth_?key|authentication_?key|key_?string|sec_?key|bgp_?key|private_?key",
    re.IGNORECASE,
)
_CREDENTIAL_METADATA_KEY = re.compile(r"(encryption_?type|key_?type|passwd_?encrypt|keychain_?name|key_?chain_?prefix)$", re.IGNORECASE)


def is_credential_key(key: Any) -> bool:
    """Identify credential names for input scrubbing, excluding key metadata."""
    name = str(key)
    return bool(_CREDENTIAL_KEY.search(name)) and not _CREDENTIAL_METADATA_KEY.search(name)


def secret_strings(value: Any) -> set[str]:
    """Extract non-empty secret strings without collecting mapping keys."""
    if hasattr(value, "get_secret_value"):
        value = value.get_secret_value()
    if isinstance(value, str):
        return {value} if value and value != NO_LOG_PLACEHOLDER else set()
    if isinstance(value, dict):
        return {secret for child in value.values() for secret in secret_strings(child)}
    if isinstance(value, (list, tuple, set)):
        return {secret for child in value for secret in secret_strings(child)}
    return set()


def container_secret_values(value: Any) -> set[str]:
    """Values safe to register with Ansible's value-based scrubber.

    Collect a complete CLI string or confirmed credential entries of a mapping.
    Structured masking covers other entries, whose values may repeat public fields.
    """
    if not isinstance(value, dict):
        return secret_strings(value)
    return {secret for key, child in value.items() if is_credential_key(key) for secret in secret_strings(child)}


def is_public_template_value(key: str, value: Any, public_keys: Collection[str]) -> bool:
    """A known public template parameter must also have a scalar value."""
    return key in public_keys and not is_credential_key(key) and isinstance(value, (str, int, float, bool, type(None)))


def project_sensitive_container(value: Any, public_keys: Collection[str], *, display: bool) -> Any:
    """Build a display or gathered projection, leaving the original value intact.

    CLI and opaque mappings are masked for display and omitted from gathered
    output. Template mappings retain only declared public scalars. A mapping
    with hidden entries is never gathered as an empty mapping, which can mean
    explicit clear on replay.
    """
    if not isinstance(value, dict):
        return NO_LOG_PLACEHOLDER if display and value not in (None, "") else None
    if not value:
        return {}
    if not public_keys:
        return NO_LOG_PLACEHOLDER if display else None

    projected = {}
    for key, child in value.items():
        if is_public_template_value(key, child, public_keys):
            projected[key] = child
        elif display and is_credential_key(key):
            projected[key] = child if child in (None, "") else NO_LOG_PLACEHOLDER
    if projected:
        return projected
    return NO_LOG_PLACEHOLDER if display else None
