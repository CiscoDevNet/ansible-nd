# -*- coding: utf-8 -*-

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Collection-wide guard: a pydantic field that holds a credential must be declared secret (issue #359)."""

from __future__ import annotations

import importlib
import pathlib
import re
import typing

import pytest

from ansible_collections.cisco.nd.plugins import module_utils
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import BaseModel, Field, SecretStr, ValidationError
from ansible_collections.cisco.nd.plugins.module_utils.models.nested import NDNestedModel

SECRET_NAME = re.compile(r"password|passwd|passphrase|secret|psk|token|auth_key|authentication_key|key_string|sec_key|bgp_key|private_key")

# Credential metadata, not credential material: key and encryption types, keychain names and prefixes.
NOT_SECRET_NAME = re.compile(r"(_encryption_type|_key_type|_passwd_encrypt|_keychain_name|_key_chain_prefix)$")

# Untagged credential fields with a planned Group 2 follow-up. Remove an entry when its module is fixed; the
# stale-entry test fails once an entry is tagged or no longer exists.
KNOWN_UNTAGGED = {
    "models.manage_networks.network_data_models.ClassicOrRoutedL3DataModel.md5_authentication_key",
    "models.manage_networks.network_data_models.ClassicOrRoutedL3DataModel.ospf_authentication_key",
    "models.manage_switches.bootstrap_models.BootstrapCredentialModel.discovery_password",
    "models.manage_switches.bootstrap_models.BootstrapCredentialModel.password",
    "models.manage_switches.bootstrap_models.BootstrapImportSwitchModel.discovery_password",
    "models.manage_switches.bootstrap_models.BootstrapImportSwitchModel.password",
    "models.manage_switches.config_models.POAPConfigModel.discovery_password",
    "models.manage_switches.config_models.PreprovisionConfigModel.discovery_password",
    "models.manage_switches.config_models.RMAConfigModel.discovery_password",
    "models.manage_switches.config_models.SwitchConfigModel.password",
    "models.manage_switches.discovery_models.AddSwitchesRequestModel.password",
    "models.manage_switches.discovery_models.ShallowDiscoveryRequestModel.password",
    "models.manage_switches.preprovision_models.PreProvisionSwitchModel.discovery_password",
    "models.manage_switches.preprovision_models.PreProvisionSwitchModel.password",
    "models.manage_switches.rma_models.RMASwitchModel.discovery_password",
    "models.manage_switches.rma_models.RMASwitchModel.password",
    "models.manage_switches.switch_actions_models.SwitchCredentialsRequestModel.switch_password",
    "models.manage_vrfs.config_models.VrfChildConfigModel.bgp_password",
    "models.manage_vrfs.config_models.VrfConfigModel.bgp_password",
    "models.manage_vrfs.config_models.VrfParentConfigModel.bgp_password",
    "models.manage_vrfs.vrf_data_models.VxlanFabricInstance.bgp_password",
}

# Tagged secrets still typed as plain ``str``. Same removal rule as KNOWN_UNTAGGED.
KNOWN_PLAIN_STR = {
    "models.links.templates.base.EbgpPasswordMixin.ebgp_password",
    "models.links.templates.base.MacsecFullMixin.macsec_fallback_key_string",
    "models.links.templates.base.MacsecFullMixin.macsec_primary_key_string",
    "models.links.templates.ebgp_vrf_lite.EbgpVrfLiteTemplateInputs.default_vrf_ebgp_neighbor_password",
}

# Existing plain Pydantic mixins that do not inherit NDBaseModel's error setting.
KNOWN_VISIBLE_VALIDATION_INPUT = {
    "models.links.templates.base.EbgpPasswordMixin",
    "models.links.templates.base.MacsecFullMixin",
}


def _models():
    """Every pydantic model class defined in ``plugins/module_utils``, keyed by its dotted path below that package."""
    root = pathlib.Path(module_utils.__path__[0])
    found = {}
    for path in sorted(root.rglob("*.py")):
        parts = path.relative_to(root).with_suffix("").parts
        if parts[-1] == "__init__":
            parts = parts[:-1]
        if not parts:
            continue
        module = importlib.import_module(".".join((module_utils.__name__,) + parts))
        for obj in vars(module).values():
            if isinstance(obj, type) and issubclass(obj, BaseModel) and obj.__module__ == module.__name__:
                found[".".join(parts + (obj.__name__,))] = obj
    return found


MODELS = _models()


def _string_types(annotation):
    return set(typing.get_args(annotation) or (annotation,)) & {str, SecretStr}


def _is_tagged(field):
    extra = field.json_schema_extra
    return (isinstance(extra, dict) and extra.get("secret") is True) or SecretStr in _string_types(field.annotation)


def _own_fields(cls):
    """Fields declared on ``cls`` itself, so an inherited field is reported once, on the class that declares it."""
    own = cls.__dict__.get("__annotations__", {})
    return {name: field for name, field in cls.model_fields.items() if name in own}


def _credential_like_fields(models=None):
    found = {}
    for path, cls in (MODELS if models is None else models).items():
        for name, field in _own_fields(cls).items():
            names = " ".join((name, (field.alias or "").lower()))
            if SECRET_NAME.search(names) and not NOT_SECRET_NAME.search(name) and _string_types(field.annotation):
                found[f"{path}.{name}"] = field
    return found


CREDENTIAL_FIELDS = _credential_like_fields()


def _tagged_fields():
    return {f"{path}.{name}": field for path, cls in MODELS.items() for name, field in _own_fields(cls).items() if _is_tagged(field)}


TAGGED_FIELDS = _tagged_fields()
MODELS_WITH_VISIBLE_VALIDATION_INPUT = {
    path
    for path, cls in MODELS.items()
    if any(_is_tagged(field) for field in cls.model_fields.values()) and not cls.model_config.get("hide_input_in_errors")
}


def test_discovery_reaches_nested_model_packages():
    """``models.manage_fabric`` and ``models.links`` have no ``__init__.py``; the guard must still see their models."""
    assert "models.manage_fabric.manage_fabric_ibgp_vxlan.VxlanIbgpManagementModel" in MODELS
    assert "models.links.templates.base.EbgpPasswordMixin" in MODELS
    assert "models.manage_vrfs.config_models.VrfConfigModel.bgp_password" in CREDENTIAL_FIELDS


def test_guard_flags_new_untagged_credentials_but_not_credential_metadata():
    class Example(BaseModel):
        switch_password: str | None = None
        auth_key_encryption_type: str | None = None
        key_id: int | None = None
        tagged_key_string: SecretStr | None = None

    fields = _credential_like_fields({"Example": Example})
    assert set(fields) == {"Example.switch_password", "Example.tagged_key_string"}
    assert [path for path, field in fields.items() if not _is_tagged(field)] == ["Example.switch_password"]


def test_credential_fields_are_declared_secret():
    untagged = sorted(path for path, field in CREDENTIAL_FIELDS.items() if not _is_tagged(field) and path not in KNOWN_UNTAGGED)
    assert not untagged, 'Tag these fields with json_schema_extra={"secret": True} and SecretStr: ' + ", ".join(untagged)


def test_declared_secrets_use_secretstr():
    plain = sorted(path for path, field in TAGGED_FIELDS.items() if SecretStr not in _string_types(field.annotation) and path not in KNOWN_PLAIN_STR)
    assert not plain, "Type these secret fields as SecretStr: " + ", ".join(plain)


@pytest.mark.parametrize(
    "known, still_open",
    [
        (KNOWN_UNTAGGED, lambda path: path in CREDENTIAL_FIELDS and not _is_tagged(CREDENTIAL_FIELDS[path])),
        (KNOWN_PLAIN_STR, lambda path: path in TAGGED_FIELDS and SecretStr not in _string_types(TAGGED_FIELDS[path].annotation)),
        (KNOWN_VISIBLE_VALIDATION_INPUT, lambda path: path in MODELS_WITH_VISIBLE_VALIDATION_INPUT),
    ],
    ids=["untagged", "plain_str", "visible_validation_input"],
)
def test_known_gap_entries_are_still_open(known, still_open):
    stale = sorted(path for path in known if not still_open(path))
    assert not stale, "Fixed or removed; drop from the known-gap list: " + ", ".join(stale)


def test_models_with_secrets_hide_input_in_errors():
    exposed = sorted(MODELS_WITH_VISIBLE_VALIDATION_INPUT - KNOWN_VISIBLE_VALIDATION_INPUT)
    assert not exposed, "Set hide_input_in_errors=True so validation errors cannot echo a rejected credential: " + ", ".join(exposed)


def test_validation_error_does_not_echo_the_rejected_secret():
    class Example(NDNestedModel):
        password: SecretStr = Field(min_length=64, json_schema_extra={"secret": True})

    canary = "short-validation-canary-359"
    with pytest.raises(ValidationError, match="at least 64") as error:
        Example(password=canary)
    assert canary not in str(error.value)
