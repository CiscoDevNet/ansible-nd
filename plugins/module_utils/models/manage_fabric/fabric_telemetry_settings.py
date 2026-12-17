# Copyright: (c) 2026, Mike Wiebe (@mwiebe) <mwiebe@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared Pydantic models for Nexus Dashboard fabric telemetry settings."""

from __future__ import annotations

from copy import deepcopy
from typing import Any, ClassVar

from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import (
    ConfigDict,
    Field,
    SerializationInfo,
    ValidationInfo,
    model_serializer,
    model_validator,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.enums import (
    TelemetryMicroburstSensitivityEnum,
    TelemetryNasExportFormatEnum,
    TelemetryNasExportTypeEnum,
    TelemetryTrafficAnalyticsEnum,
    TelemetryTrafficAnalyticsScopeEnum,
    TelemetryUdpCategorizationEnum,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.nested import NDNestedModel


class TelemetryAnalysisSettingsModel(NDNestedModel):
    """
    # Summary

    Telemetry analysis configuration.

    ## Raises

    None
    """

    model_config = ConfigDict(
        str_strip_whitespace=True,
        validate_assignment=True,
        populate_by_name=True,
        extra="allow",
    )

    is_enabled: bool = Field(alias="isEnabled", description="Enable telemetry analysis", default=False)


class TelemetryEnergyManagementModel(NDNestedModel):
    """
    # Summary

    Energy management telemetry configuration.

    ## Raises

    None
    """

    model_config = ConfigDict(
        str_strip_whitespace=True,
        validate_assignment=True,
        populate_by_name=True,
        extra="allow",
    )

    cost: float = Field(description="Energy cost per unit", default=0.1)


class TelemetryFlowCollectionModel(NDNestedModel):
    """
    # Summary

    Telemetry flow collection configuration.

    ## Raises

    None
    """

    model_config = ConfigDict(
        str_strip_whitespace=True,
        validate_assignment=True,
        populate_by_name=True,
        extra="allow",
    )

    # These writable OpenAPI roots are not exposed as public Ansible options.
    # A full replacement must nevertheless carry their controller-returned
    # values forward.  Keep them out of normal module output while allowing
    # prepare_for_replacement() to copy the sanitized response values.
    replacement_preserve_fields: ClassVar[set[str]] = {
        "flowCollectionModes",
        "flowRules",
        "trafficAnalyticsRules",
    }
    config_exclude_fields: ClassVar[set[str]] = replacement_preserve_fields

    traffic_analytics: TelemetryTrafficAnalyticsEnum = Field(
        alias="trafficAnalytics",
        description="Traffic analytics state",
        default=TelemetryTrafficAnalyticsEnum.DISABLED,
    )
    traffic_analytics_scope: TelemetryTrafficAnalyticsScopeEnum = Field(
        alias="trafficAnalyticsScope",
        description="Traffic analytics scope",
        default=TelemetryTrafficAnalyticsScopeEnum.INTRA_FABRIC,
    )
    udp_categorization: TelemetryUdpCategorizationEnum = Field(
        alias="udpCategorization",
        description="UDP categorization",
        default=TelemetryUdpCategorizationEnum.DISABLED,
    )

    @model_serializer(mode="wrap")
    def serialize_required_flow_collection_modes(self, handler, info: SerializationInfo) -> Any:
        """Supply the required wire object without adding public or comparison state."""
        data = handler(self)
        if isinstance(data, dict):
            data = self._apply_payload_defaults(data, info)
            if (info.context or {}).get("mode") == "payload":
                data.setdefault("flowCollectionModes", {})
        return data

    @model_validator(mode="before")
    @classmethod
    def strip_read_only_response_data(cls, data: Any, info: ValidationInfo) -> Any:
        """Drop controller-only telemetry data before it can reach a PUT.

        The three opaque writable roots above are retained for exact-state
        replacement, but their response-only identifiers are not legal PUT
        input.  The remaining top-level keys are wholly read-only and are
        discarded.  Work on a deep copy so parsing a response never mutates the
        endpoint result retained by callers.
        """
        if not isinstance(data, dict) or (info.context or {}).get("mode") != "response":
            return data

        cleaned = deepcopy(data)
        for key in (
            "flowCollectionCapabilities",
            "flow_collection_capabilities",
            "operatingMode",
            "operating_mode",
            "trafficAnalyticsCompatibilityProtocol",
            "traffic_analytics_compatibility_protocol",
        ):
            cleaned.pop(key, None)

        flow_rules = cleaned.get("flowRules", cleaned.get("flow_rules"))
        if isinstance(flow_rules, dict):
            for collection_key in (
                "vrfFlowRules",
                "vrf_flow_rules",
                "interfaceFlowRules",
                "interface_flow_rules",
                "l3OutFlowRules",
                "l3_out_flow_rules",
            ):
                rules = flow_rules.get(collection_key)
                if not isinstance(rules, list):
                    continue
                for rule in rules:
                    if not isinstance(rule, dict):
                        continue
                    rule.pop("uuid", None)
                    attributes = rule.get("attributes")
                    if isinstance(attributes, list):
                        for attribute in attributes:
                            if isinstance(attribute, dict):
                                attribute.pop("attributeId", None)
                                attribute.pop("attribute_id", None)
                    if collection_key not in {
                        "interfaceFlowRules",
                        "interface_flow_rules",
                    }:
                        continue
                    interfaces = rule.get("interfaceCollection", rule.get("interface_collection"))
                    if isinstance(interfaces, list):
                        for interface in interfaces:
                            if isinstance(interface, dict):
                                interface.pop("switchId", None)
                                interface.pop("switch_id", None)

        traffic_analytics_rules = cleaned.get("trafficAnalyticsRules", cleaned.get("traffic_analytics_rules"))
        if isinstance(traffic_analytics_rules, dict):
            interface_rules = traffic_analytics_rules.get("interfaceRules", traffic_analytics_rules.get("interface_rules"))
            if isinstance(interface_rules, list):
                for rule in interface_rules:
                    if not isinstance(rule, dict):
                        continue
                    rule.pop("uuid", None)
                    interfaces = rule.get("interfaceCollection", rule.get("interface_collection"))
                    if isinstance(interfaces, list):
                        for interface in interfaces:
                            if isinstance(interface, dict):
                                interface.pop("switchId", None)
                                interface.pop("switch_id", None)
        return cleaned


class TelemetryMicroburstModel(NDNestedModel):
    """
    # Summary

    Microburst detection configuration.

    ## Raises

    None
    """

    model_config = ConfigDict(
        str_strip_whitespace=True,
        validate_assignment=True,
        populate_by_name=True,
        extra="allow",
    )

    microburst: bool = Field(description="Enable microburst detection", default=False)
    sensitivity: TelemetryMicroburstSensitivityEnum = Field(
        description="Microburst sensitivity level",
        default=TelemetryMicroburstSensitivityEnum.LOW,
    )


class TelemetryNasExportSettingsModel(NDNestedModel):
    """
    # Summary

    NAS export settings for telemetry.

    ## Raises

    None
    """

    model_config = ConfigDict(
        str_strip_whitespace=True,
        validate_assignment=True,
        populate_by_name=True,
        extra="allow",
    )

    export_type: TelemetryNasExportTypeEnum = Field(
        alias="exportType",
        description="Export type",
        default=TelemetryNasExportTypeEnum.FULL,
    )
    export_format: TelemetryNasExportFormatEnum = Field(
        alias="exportFormat",
        description="Export format",
        default=TelemetryNasExportFormatEnum.JSON,
    )


class TelemetryNasModel(NDNestedModel):
    """
    # Summary

    NAS (Network Attached Storage) telemetry configuration.

    ## Raises

    None
    """

    model_config = ConfigDict(
        str_strip_whitespace=True,
        validate_assignment=True,
        populate_by_name=True,
        extra="allow",
    )

    server: str = Field(description="Configured NAS server name", default="")
    export_settings: TelemetryNasExportSettingsModel = Field(
        alias="exportSettings",
        description="NAS export settings",
        default_factory=TelemetryNasExportSettingsModel,
    )


class TelemetrySettingsModel(NDNestedModel):
    """
    # Summary

    Complete telemetry configuration for the fabric.

    ## Raises

    None
    """

    model_config = ConfigDict(
        str_strip_whitespace=True,
        validate_assignment=True,
        populate_by_name=True,
        extra="allow",
    )

    flow_collection: TelemetryFlowCollectionModel = Field(
        alias="flowCollection",
        description="Flow collection settings",
        default_factory=TelemetryFlowCollectionModel,
    )
    microburst: TelemetryMicroburstModel = Field(
        description="Microburst detection settings",
        default_factory=TelemetryMicroburstModel,
    )
    analysis_settings: TelemetryAnalysisSettingsModel = Field(
        alias="analysisSettings",
        description="Analysis settings",
        default_factory=TelemetryAnalysisSettingsModel,
    )
    nas: TelemetryNasModel | None = Field(description="NAS telemetry configuration", default=None)
    energy_management: TelemetryEnergyManagementModel = Field(
        alias="energyManagement",
        description="Energy management settings",
        default_factory=TelemetryEnergyManagementModel,
    )
