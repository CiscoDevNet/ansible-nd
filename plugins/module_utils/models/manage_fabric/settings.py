# Copyright: (c) 2026, Cisco and/or its affiliates.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

from functools import lru_cache
from typing import ClassVar, Literal, get_args

from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import Field
from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.manage_fabric_base import _build_options_from_model
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.manage_fabric_common import ExternalStreamingSettingsModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.manage_fabric_ibgp_vxlan import (
    IbgpTelemetrySettingsModel,
    VxlanIbgpTelemetrySettingsModel,
)


@lru_cache(maxsize=None)
def _owned_fields(model: type[NDBaseModel]) -> dict:
    """Map writable public API fields to their Ansible names and child fields."""
    fields = {}
    for name, option in _build_options_from_model(model).items():
        field = model.model_fields[name]
        children = None
        if option.get("options"):
            annotation = field.annotation
            nested = next(t for t in (annotation, *get_args(annotation)) if isinstance(t, type) and issubclass(t, NDBaseModel))
            children = _owned_fields(nested)
        fields[field.alias or name] = (name, children)
    return fields


def _select_owned(settings: dict, fields: dict, *, ansible_names: bool = False) -> dict:
    result = {}
    for key, (name, children) in fields.items():
        if key not in settings or settings[key] is None:
            continue
        value = settings[key]
        if children is not None:
            if not isinstance(value, dict):
                raise ValueError(f"Controller returned a non-object for {key}")
            value = _select_owned(value, children, ansible_names=ansible_names)
            if not value:
                continue
        result[name if ansible_names else key] = value
    return result


def _replace_owned(current: dict, desired: dict, fields: dict) -> dict:
    """Replace managed values while retaining writable children outside our scope."""
    updated = {key: value for key, value in current.items() if key not in fields}
    for key, (_ansible_name, children) in fields.items():
        if children is None:
            if key in desired:
                updated[key] = desired[key]
            continue
        child = _replace_owned(current.get(key) or {}, desired.get(key, {}), children)
        if child or key in desired:
            updated[key] = child
    return updated


def _present_defaults(defaults: dict, current: dict, supplied: dict, fields: dict) -> dict:
    """Reset managed values reported by ND and complete newly supplied objects."""
    result = {}
    for key, default in defaults.items():
        if key not in current and key not in supplied:
            continue
        children = fields[key][1]
        if children is None or key in supplied:
            result[key] = default
        else:
            result[key] = _present_defaults(default, current[key], {}, children)
    return result


def _merge_settings(current: dict, supplied: dict) -> dict:
    updated = dict(current)
    for key, value in supplied.items():
        previous = updated.get(key)
        updated[key] = _merge_settings(previous, value) if isinstance(previous, dict) and isinstance(value, dict) else value
    return updated


class FabricSettingsBlock(NDBaseModel):
    """One fabric settings block. Full fabric data is kept in the orchestrator."""

    identifiers: ClassVar[list[str]] = ["fabric_name"]
    identifier_strategy: ClassVar[Literal["single"]] = "single"
    public_model: ClassVar[type[NDBaseModel]]

    fabric_name: str = Field(alias="name", min_length=1)
    settings: dict = Field(default_factory=dict)
    fabric_type: str | None = Field(default=None, exclude=True)
    intent: str = Field(default="merged", exclude=True)

    @classmethod
    def get_argument_spec(cls) -> dict:
        return {
            "fabric_name": {"type": "str", "required": True},
            "state": {"type": "str", "choices": ["merged", "replaced", "deleted", "gathered"], "default": "merged"},
            "settings": {"type": "dict", "options": _build_options_from_model(cls.public_model)},
        }

    @classmethod
    def input_settings(cls, settings: dict) -> dict:
        validated = cls.public_model.from_config(settings)
        values = validated.model_dump(by_alias=True, exclude_unset=True, exclude_none=True, mode="json")
        return cls.owned_settings(values)

    @classmethod
    def owned_settings(cls, settings: dict, *, ansible_names: bool = False) -> dict:
        return _select_owned(settings, _owned_fields(cls.public_model), ansible_names=ansible_names)

    @classmethod
    def replace_owned_settings(cls, current: dict, desired: dict) -> dict:
        return _replace_owned(current, desired, _owned_fields(cls.public_model))

    @classmethod
    def reset_defaults(cls, fabric_type: str | None) -> dict:
        model = cls.public_model
        if model is IbgpTelemetrySettingsModel and fabric_type == "vxlanIbgp":
            model = VxlanIbgpTelemetrySettingsModel
        return cls.owned_settings(model().model_dump(by_alias=True, exclude_none=True, mode="json"))

    def prepare_for_replacement(self, existing: FabricSettingsBlock) -> FabricSettingsBlock:
        # A settings deletion is an update of the existing fabric, so all
        # three writable states use the state machine's exact-item planner.
        current = existing.settings
        if self.intent == "merged":
            base = current
        else:
            base = _present_defaults(self.reset_defaults(existing.fabric_type), current, self.settings, _owned_fields(self.public_model))
        if self.public_model is ExternalStreamingSettingsModel:
            # Lists and the opaque syslog mapping are replaced as whole values.
            target = {**base, **self.settings}
        else:
            target = _merge_settings(base, self.settings)
        if self.intent == "merged" and "flowCollection" in self.settings and "flowCollection" in target and "trafficAnalytics" not in target["flowCollection"]:
            # The PUT schema requires the mode whenever a flow object is sent.
            default_flow = self.reset_defaults(existing.fabric_type)["flowCollection"]
            target["flowCollection"] = {"trafficAnalytics": default_flow["trafficAnalytics"], **target["flowCollection"]}
        return self.model_copy(update={"settings": target})

    def get_diff(self, other: NDBaseModel, exclude_unset: bool = False) -> bool:
        if not isinstance(other, type(self)):
            return False
        return self.fabric_name == other.fabric_name and self.settings == other.settings


class FabricTelemetrySettingsBlock(FabricSettingsBlock):
    public_model = IbgpTelemetrySettingsModel


class FabricExternalStreamingSettingsBlock(FabricSettingsBlock):
    public_model = ExternalStreamingSettingsModel

    @staticmethod
    def _settings_for_comparison(settings: dict) -> dict:
        if "email" not in settings:
            return settings
        profiles = []
        for profile in settings["email"]:
            collection = profile.get("collectionSettings")
            if isinstance(collection, dict) and collection.get("collectionType") == "basic" and collection.get("riskAndConformanceReports") == []:
                # ND 4.3.1 echoes an empty report list for a basic profile
                # even when the request omits it. Keep the wire values intact.
                collection = {key: value for key, value in collection.items() if key != "riskAndConformanceReports"}
                profile = {**profile, "collectionSettings": collection}
            profiles.append(profile)
        return {**settings, "email": profiles}

    def get_diff(self, other: NDBaseModel, exclude_unset: bool = False) -> bool:
        if not isinstance(other, type(self)) or self.fabric_name != other.fabric_name:
            return False
        return self._settings_for_comparison(self.settings) == self._settings_for_comparison(other.settings)
