# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Playbook-facing Pydantic models for network configuration."""

from __future__ import annotations

from typing import Any, ClassVar, Literal

from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import (
    ConfigDict,
    Field,
    ValidationInfo,
    field_validator,
    model_validator,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.models.nested import NDNestedModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_networks.enums import (
    DpuAffinity,
    MappingType,
    NetworkMode,
    NetworkType,
    PublicNetworkAttachmentMode,
    VlanNetworkType,
    public_network_attachment_mode_choices,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_networks.validators import (
    NetworkValidators,
)

_VLAN_NETWORK_TYPE_ALIASES = {
    "normal": "normal",
    "primary": "privatePrimary",
    "privatePrimary": "privatePrimary",
    "community": "privateSecondaryCommunity",
    "privateSecondaryCommunity": "privateSecondaryCommunity",
    "isolated": "privateSecondaryIsolated",
    "privateSecondaryIsolated": "privateSecondaryIsolated",
}
_PRIVATE_SECONDARY_VLAN_NETWORK_TYPES = frozenset({"privateSecondaryCommunity", "privateSecondaryIsolated"})

_NORMAL_NETWORK_INTERFACE_MODES = frozenset(
    {
        PublicNetworkAttachmentMode.ACCESS.value,
        PublicNetworkAttachmentMode.DOT1Q_TUNNEL.value,
        PublicNetworkAttachmentMode.TRUNK.value,
    }
)
_PRIVATE_PRIMARY_INTERFACE_MODES = frozenset(
    {
        PublicNetworkAttachmentMode.PROMISCUOUS.value,
        PublicNetworkAttachmentMode.TRUNK_PROMISCUOUS.value,
    }
)
_PRIVATE_SECONDARY_INTERFACE_MODES = frozenset(
    {
        PublicNetworkAttachmentMode.PVLAN_HOST.value,
        PublicNetworkAttachmentMode.TRUNK_SECONDARY.value,
    }
)
_INTERFACE_MODES_WITH_INTERFACE_GROUP = frozenset(
    {
        PublicNetworkAttachmentMode.ACCESS.value,
        PublicNetworkAttachmentMode.TRUNK.value,
    }
)

NETWORK_DEFINITION_INTENT_FIELDS = frozenset(
    {
        "network_id",
        "networkId",
        "network_type",
        "networkType",
        "display_name",
        "displayName",
        "vrf_name",
        "vrfName",
        "vlan_id",
        "vlanId",
        "vlan_network_type",
        "vlanNetworkType",
        "primary_network_id",
        "primaryNetworkId",
        "network_mode",
        "mtu",
        "arp_suppression",
        "arpSuppression",
        "netflow_enable",
        "netflowEnable",
        "vlan_name",
        "vlanName",
        "route_target_both",
        "routeTargetBoth",
        "x_connect",
        "xConnect",
        "multicast_group_address",
        "multicastGroup",
        "gateway_ipv4_address",
        "gatewayIpv4Address",
        "gateway_ipv6_address",
        "gatewayIpv6Address",
        "secondary_gateway_ipv4_collection",
        "secondaryGatewayIpv4Collection",
        "secondary_gateway_ipv6_collection",
        "secondaryGatewayIpv6Collection",
        "vlan_intf_desc",
        "vlanIntfDesc",
        "routing_tag",
        "routingTag",
        "dhcp_servers",
        "dhcpServers",
        "loopback_id",
        "loopbackId",
        "igmp_version",
        "igmpVersion",
        "trm_enable",
        "trmEnable",
        "ipv6_trm",
        "ipv6Trm",
        "vlan_netflow_monitor",
        "l2NetflowMonitor",
        "interface_netflow_monitor",
        "l3NetflowMonitor",
        "gateway_on_border",
        "gatewayOnBorder",
        "child_fabric_config",
        "childFabricConfig",
    }
)
NETWORK_MODE_INFERENCE_FIELDS = NETWORK_DEFINITION_INTENT_FIELDS - {"child_fabric_config", "childFabricConfig"}
_L3_NETWORK_MODE_INTENT_FIELDS = frozenset(
    {
        "mtu",
        "arp_suppression",
        "arpSuppression",
        "vrf_name",
        "vrfName",
        "gateway_ipv4_address",
        "gatewayIpv4Address",
        "gateway_ipv6_address",
        "gatewayIpv6Address",
        "secondary_gateway_ipv4_collection",
        "secondaryGatewayIpv4Collection",
        "secondary_gateway_ipv6_collection",
        "secondaryGatewayIpv6Collection",
        "vlan_intf_desc",
        "vlanIntfDesc",
        "routing_tag",
        "routingTag",
        "dhcp_servers",
        "dhcpServers",
        "loopback_id",
        "loopbackId",
        "igmp_version",
        "igmpVersion",
        "trm_enable",
        "trmEnable",
        "ipv6_trm",
        "ipv6Trm",
        "interface_netflow_monitor",
        "l3NetflowMonitor",
        "gateway_on_border",
        "gatewayOnBorder",
    }
)


def has_l3_definition_intent_for_network_mode(data: dict[str, Any]) -> bool:
    """Return true when omitted network mode can still be inferred as Layer 3."""
    return any(data.get(field) is not None for field in _L3_NETWORK_MODE_INTENT_FIELDS)


class NetworkInterfaceConfigModel(NDNestedModel):
    """Playbook-facing network interface attachment entry."""

    model_config = ConfigDict(extra="forbid")

    identifiers: ClassVar[list[str]] = []

    mode: str = Field(default=...)
    interface_range: str = Field(default=...)
    interface_group_name: str | None = Field(default=None)
    native_vlan: bool | None = Field(default=False)
    mapping_type: str | None = Field(default=None)
    customer_vlan: int | None = Field(default=None)

    @field_validator("mode", mode="before")
    @classmethod
    def _validate_mode(cls, v: str | None) -> str | None:
        choices = public_network_attachment_mode_choices()
        if v not in choices:
            raise ValueError("mode must be one of: " + ", ".join(choices))
        return v

    @field_validator("mapping_type", mode="before")
    @classmethod
    def _validate_mapping_type(cls, v: str | None) -> str | None:
        if v is not None and v not in MappingType.choices():
            raise ValueError("mapping_type must be one of: " + ", ".join(MappingType.choices()))
        return v

    @field_validator("interface_range", "interface_group_name", mode="before")
    @classmethod
    def _validate_interface_text(cls, v: str | None) -> str | None:
        return NetworkValidators.validate_interface_range(v)

    @field_validator("customer_vlan", mode="before")
    @classmethod
    def _validate_customer_vlan(cls, v: int | None) -> int | None:
        return NetworkValidators.validate_vlan_id(v)

    @model_validator(mode="after")
    def _check_interface_target(self):
        if self.native_vlan and self.mode != PublicNetworkAttachmentMode.TRUNK.value:
            raise ValueError("native_vlan can only be used when mode=trunk")
        if self.interface_group_name is not None and self.mode not in _INTERFACE_MODES_WITH_INTERFACE_GROUP:
            raise ValueError("interface_group_name can only be used when mode is access or trunk")
        if self.mapping_type is not None and self.mode != PublicNetworkAttachmentMode.TRUNK.value:
            raise ValueError("mapping_type can only be used when mode=trunk")
        if self.customer_vlan is not None and self.mapping_type != MappingType.SINGLE.value:
            raise ValueError("customer_vlan can only be used when mapping_type=single")
        if self.mapping_type == MappingType.SINGLE.value and self.customer_vlan is None:
            raise ValueError("customer_vlan is required when mapping_type=single")
        if self.native_vlan and self.mapping_type == MappingType.SINGLE.value:
            raise ValueError("native_vlan cannot be true when mapping_type=single")
        return self


class NetworkAttachmentOptionsConfigModel(NDNestedModel):
    """Playbook-facing network attachment instance values."""

    model_config = ConfigDict(extra="forbid")

    identifiers: ClassVar[list[str]] = []

    dpu_secure: bool | None = Field(default=None)
    dpu_affinity: DpuAffinity | None = Field(default=None)
    svi_enabled: bool | None = Field(default=None)
    switch_route_target_import: list[str] | None = Field(default=None)
    switch_route_target_export: list[str] | None = Field(default=None)
    is_active: bool | None = Field(default=None)


class NetworkAttachmentConfigModel(NDNestedModel):
    """Playbook-facing switch attachment entry."""

    model_config = ConfigDict(extra="forbid")

    identifiers: ClassVar[list[str]] = []

    ip_address: str
    vlan_id: int | None = Field(default=None)
    interfaces: list[NetworkInterfaceConfigModel] | None = Field(default=None)
    deploy: bool | None = True
    attachment_options: NetworkAttachmentOptionsConfigModel | None = Field(default=None)
    freeform_config: str | None = Field(default=None)

    @field_validator("ip_address", mode="before")
    @classmethod
    def _validate_ip(cls, v: str | None) -> str | None:
        return NetworkValidators.validate_ipv4_address(v)

    @field_validator("vlan_id", mode="before")
    @classmethod
    def _validate_vlan(cls, v: int | None) -> int | None:
        return NetworkValidators.validate_vlan_id(v)


class NetworkChildConfigModel(NDNestedModel):
    """Per-child-fabric override entry for MSD/MFD parent workflows."""

    model_config = ConfigDict(extra="forbid")

    identifiers: ClassVar[list[str]] = []

    fabric_name: str
    x_connect: bool | None = Field(default=None, alias="xConnect")
    multicast_group_address: str | None = Field(default=None, alias="multicastGroup")
    dhcp_servers: list[dict[str, Any]] | None = Field(default=None, alias="dhcpServers")
    loopback_id: int | None = Field(default=None, alias="loopbackId")
    igmp_version: int | None = Field(default=None, alias="igmpVersion")
    trm_enable: bool | None = Field(default=None, alias="trmEnable")
    ipv6_trm: bool | None = Field(default=None, alias="ipv6Trm")
    netflow_enable: bool | None = Field(default=None, alias="netflowEnable")
    vlan_netflow_monitor: str | None = Field(default=None, alias="l2NetflowMonitor")
    interface_netflow_monitor: str | None = Field(default=None, alias="l3NetflowMonitor")
    gateway_on_border: bool | None = Field(default=None, alias="gatewayOnBorder")

    @model_validator(mode="before")
    @classmethod
    def _normalize_child_keys(cls, data):
        if not isinstance(data, dict):
            return data

        normalized = dict(data)
        if "arp_suppression" in normalized or "arpSuppression" in normalized:
            raise ValueError("arp_suppression is parent-owned and cannot be set in child_fabric_config")
        if "l2_fabric_data" in normalized or "l2FabricData" in normalized:
            raise ValueError("l2_fabric_data is not supported; use multicast_group_address in child_fabric_config")

        normalized["dhcp_servers"] = NetworkConfigModel._normalize_dhcp_servers(normalized)
        return normalized

    @field_validator("multicast_group_address", mode="before")
    @classmethod
    def _validate_multicast_group(cls, v: str | None) -> str | None:
        return NetworkValidators.validate_multicast_ipv4(v)

    @field_validator("igmp_version", mode="before")
    @classmethod
    def _validate_igmp(cls, v: int | None) -> int | None:
        return NetworkValidators.validate_igmp_version(v)

    @field_validator("vlan_netflow_monitor", "interface_netflow_monitor", mode="before")
    @classmethod
    def _normalize_optional_text(cls, v: str | None) -> str | None:
        if v == "":
            return None
        return v

    @model_validator(mode="after")
    def _check_child_cross_field_rules(self):
        if self.igmp_version is not None and self.trm_enable is False:
            raise ValueError("igmp_version requires trm_enable=true")
        monitors = [field for field in ("vlan_netflow_monitor", "interface_netflow_monitor") if getattr(self, field) is not None]
        if monitors and self.netflow_enable is False:
            raise ValueError("netflow monitor fields require netflow_enable=true: " + ", ".join(monitors))
        return self

    @staticmethod
    def _validate_igmp_trm_binding(*, igmp_version: int | None, trm_enable: bool | None) -> None:
        if igmp_version is not None and trm_enable is not True:
            raise ValueError("igmp_version requires trm_enable=true")

    @staticmethod
    def _validate_netflow_monitor_bindings(
        *,
        netflow_enable: bool | None,
        vlan_netflow_monitor: str | None,
        interface_netflow_monitor: str | None,
    ) -> None:
        monitor_fields = {
            "vlan_netflow_monitor": vlan_netflow_monitor,
            "interface_netflow_monitor": interface_netflow_monitor,
        }
        configured = [field for field, value in monitor_fields.items() if value is not None]
        if configured and netflow_enable is not True:
            raise ValueError("netflow monitor fields require netflow_enable=true: " + ", ".join(configured))

    @classmethod
    def validate_feature_dependencies(cls, requested: dict[str, Any], effective: dict[str, Any]) -> None:
        """
        # Summary

        Validate requested dependent fields against effective feature flags.

        ## Raises

        ### ValueError

        - IGMP or NetFlow monitors are configured without their enabled feature.
        """
        cls._validate_igmp_trm_binding(igmp_version=requested.get("igmp_version"), trm_enable=effective.get("trm_enable"))
        cls._validate_netflow_monitor_bindings(
            netflow_enable=effective.get("netflow_enable"),
            vlan_netflow_monitor=requested.get("vlan_netflow_monitor"),
            interface_netflow_monitor=requested.get("interface_netflow_monitor"),
        )

    def validate_network_mode(self, network_mode: str | None) -> None:
        """Validate child overrides against the effective child Network mode."""
        if network_mode == NetworkMode.LAYER2.value:
            if self.interface_netflow_monitor is not None:
                raise ValueError(f"child_fabric_config[{self.fabric_name}].interface_netflow_monitor is not valid for layer2 networks")
            invalid = sorted(
                field
                for field in (_L3_NETWORK_MODE_INTENT_FIELDS - {"interface_netflow_monitor"}) & self.model_fields_set
                if getattr(self, field, None) is not None
            )
            if invalid:
                raise ValueError(f"child_fabric_config[{self.fabric_name}] layer2 networks do not support L3 properties: {', '.join(invalid)}")
        elif network_mode in (NetworkMode.LAYER3.value, NetworkMode.LAYER2_WITH_VRF.value) and self.x_connect:
            raise ValueError(f"child_fabric_config[{self.fabric_name}].x_connect is only valid for layer2 networks")


class NetworkConfigModel(NDBaseModel):
    """Playbook-facing network config for standalone fabrics."""

    identifiers: ClassVar[list[str]] = ["network_name"]
    identifier_strategy: ClassVar[Literal["single", "composite", "hierarchical", "singleton"] | None] = "single"

    network_name: str = Field(alias="networkName")
    network_id: int | None = Field(default=None, alias="networkId")
    network_type: str | None = Field(default=None, alias="networkType")
    display_name: str | None = Field(default=None, alias="displayName")
    vrf_name: str | None = Field(default=None, alias="vrfName", max_length=32)
    vlan_id: int | None = Field(default=None, alias="vlanId")
    vlan_network_type: str | None = Field(default=None, alias="vlanNetworkType")
    primary_network_id: int | None = Field(default=None, alias="primaryNetworkId")
    network_mode: str | None = None
    vlan_name: str | None = Field(default=None, alias="vlanName")
    route_target_both: bool | None = Field(default=None, alias="routeTargetBoth")
    x_connect: bool | None = Field(default=None, alias="xConnect")
    multicast_group_address: str | None = Field(default=None, alias="multicastGroup")
    gateway_ipv4_address: str | None = Field(default=None, alias="gatewayIpv4Address")
    gateway_ipv6_address: str | None = Field(default=None, alias="gatewayIpv6Address")
    secondary_gateway_ipv4_collection: list[str] | None = Field(default=None, alias="secondaryGatewayIpv4Collection")
    secondary_gateway_ipv6_collection: list[str] | None = Field(default=None, alias="secondaryGatewayIpv6Collection")
    vlan_intf_desc: str | None = Field(default=None, alias="vlanIntfDesc")
    mtu: int | None = Field(default=9216)
    arp_suppression: bool | None = Field(default=False, alias="arpSuppression")
    routing_tag: int | None = Field(default=None, alias="routingTag")
    dhcp_servers: list[dict[str, Any]] | None = Field(default=None, alias="dhcpServers")
    loopback_id: int | None = Field(default=None, alias="loopbackId")
    igmp_version: int | None = Field(default=None, alias="igmpVersion")
    trm_enable: bool | None = Field(default=None, alias="trmEnable")
    ipv6_trm: bool | None = Field(default=None, alias="ipv6Trm")
    netflow_enable: bool | None = Field(default=False, alias="netflowEnable")
    vlan_netflow_monitor: str | None = Field(default=None, alias="l2NetflowMonitor")
    interface_netflow_monitor: str | None = Field(default=None, alias="l3NetflowMonitor")
    gateway_on_border: bool | None = Field(default=None, alias="gatewayOnBorder")
    deploy: bool = True
    attach: list[NetworkAttachmentConfigModel] | None = None

    @model_validator(mode="before")
    @classmethod
    def _normalize_network_keys(cls, data, info: ValidationInfo):
        """Normalize canonical nested structures before model validation."""
        if not isinstance(data, dict):
            return data

        normalized = dict(data)
        if "l2_fabric_data" in normalized or "l2FabricData" in normalized:
            raise ValueError("l2_fabric_data is not supported; use explicit L2 fabric fields such as multicast_group_address")

        normalized["dhcp_servers"] = cls._normalize_dhcp_servers(normalized)
        context = info.context or {}
        normalized["network_mode"] = cls._normalize_effective_network_mode(
            normalized,
            defer_omitted_network_mode=bool(context.get("defer_omitted_network_mode")),
            existing_network_mode=context.get("existing_network_mode"),
            default_network_type=context.get("default_network_type"),
        )

        return normalized

    @staticmethod
    def _normalize_effective_network_mode(
        data: dict[str, Any],
        defer_omitted_network_mode: bool = False,
        existing_network_mode: str | None = None,
        default_network_type: str | None = None,
    ) -> str | None:
        """Return the explicit or derived network mode used by runtime payload construction."""
        network_mode = data.get("network_mode")
        if network_mode:
            return network_mode
        if existing_network_mode is not None:
            return existing_network_mode
        if not NetworkConfigModel._has_definition_intent_for_network_mode(data):
            return None
        if defer_omitted_network_mode:
            return None
        vlan_network_type = data.get("vlan_network_type") or data.get("vlanNetworkType")
        if vlan_network_type in _VLAN_NETWORK_TYPE_ALIASES:
            vlan_network_type = _VLAN_NETWORK_TYPE_ALIASES[vlan_network_type]
        if vlan_network_type in _PRIVATE_SECONDARY_VLAN_NETWORK_TYPES:
            return NetworkMode.LAYER2.value
        if default_network_type == NetworkType.EXTERNAL_CONNECTIVITY.value:
            return NetworkMode.LAYER2.value
        if vlan_network_type == VlanNetworkType.PRIVATE_PRIMARY.value and not has_l3_definition_intent_for_network_mode(data):
            return NetworkMode.LAYER2.value
        return NetworkMode.LAYER3.value

    @staticmethod
    def _has_definition_intent_for_network_mode(data: dict[str, Any]) -> bool:
        """Return true when sparse input is intended to create or update a network definition."""
        return any(data.get(field) is not None for field in NETWORK_MODE_INFERENCE_FIELDS)

    @staticmethod
    def _normalize_dhcp_servers(data: dict[str, Any]) -> list[dict[str, Any]] | None:
        """Normalize DHCP server keys into API serverAddress/serverVrf shape."""
        servers = data.get("dhcp_servers")
        if servers is None:
            servers = data.get("dhcpServers")
        if servers is None:
            return None
        normalized_servers: list[dict[str, Any]] = []
        for server in servers:
            if not isinstance(server, dict):
                continue
            address = server.get("server_address") or server.get("serverAddress")
            vrf = server.get("server_vrf") or server.get("serverVrf")
            if address:
                item = {"server_address": address}
                if vrf:
                    item["server_vrf"] = vrf
                normalized_servers.append(item)
        return normalized_servers

    @field_validator("network_name", mode="before")
    @classmethod
    def _validate_network_name(cls, v: str | None) -> str | None:
        return NetworkValidators.validate_network_name(v)

    @field_validator("network_id", mode="before")
    @classmethod
    def _validate_network_id(cls, v: int | None) -> int | None:
        return NetworkValidators.validate_network_id(v)

    @field_validator("network_type", mode="before")
    @classmethod
    def _validate_network_type(cls, v: str | None) -> str | None:
        if v is None:
            return None
        if v in (NetworkType.USER_DEFINED.value, "user_defined"):
            return NetworkType.USER_DEFINED.value
        raise ValueError("network_type must be omitted unless using user_defined")

    @field_validator("vlan_id", mode="before")
    @classmethod
    def _validate_vlan_id(cls, v: int | None) -> int | None:
        return NetworkValidators.validate_vlan_id(v)

    @field_validator("vlan_network_type", mode="before")
    @classmethod
    def _validate_vlan_network_type(cls, v: str | None) -> str | None:
        if v is None:
            return None
        if v not in _VLAN_NETWORK_TYPE_ALIASES:
            raise ValueError("vlan_network_type must be one of: " + ", ".join(sorted(_VLAN_NETWORK_TYPE_ALIASES)))
        return _VLAN_NETWORK_TYPE_ALIASES[v]

    @field_validator("primary_network_id", mode="before")
    @classmethod
    def _validate_primary_network_id(cls, v: int | None) -> int | None:
        return NetworkValidators.validate_network_id(v)

    @field_validator("gateway_ipv4_address", mode="before")
    @classmethod
    def _validate_ipv4_cidr(cls, v: str | None) -> str | None:
        if v == "":
            return v
        return NetworkValidators.validate_cidrv4(v)

    @field_validator("multicast_group_address", mode="before")
    @classmethod
    def _validate_multicast_group(cls, v: str | None) -> str | None:
        return NetworkValidators.validate_multicast_ipv4(v)

    @field_validator("gateway_ipv6_address", mode="before")
    @classmethod
    def _validate_ipv6_cidr(cls, v: str | None) -> str | None:
        if v == "":
            return v
        return NetworkValidators.validate_cidrv6(v)

    @field_validator("secondary_gateway_ipv4_collection", mode="before")
    @classmethod
    def _validate_ipv4_collection(cls, v: list[str] | None) -> list[str] | None:
        return [NetworkValidators.validate_cidrv4(item) for item in v] if v is not None else None

    @field_validator("secondary_gateway_ipv6_collection", mode="before")
    @classmethod
    def _validate_ipv6_collection(cls, v: list[str] | None) -> list[str] | None:
        return [NetworkValidators.validate_cidrv6(item) for item in v] if v is not None else None

    @field_validator("mtu", mode="before")
    @classmethod
    def _validate_mtu(cls, v: int | None) -> int | None:
        return NetworkValidators.validate_mtu(v)

    @field_validator("igmp_version", mode="before")
    @classmethod
    def _validate_igmp(cls, v: int | None) -> int | None:
        return NetworkValidators.validate_igmp_version(v)

    @field_validator("vlan_netflow_monitor", "interface_netflow_monitor", mode="before")
    @classmethod
    def _normalize_optional_text(cls, v: str | None) -> str | None:
        if v == "":
            return None
        return v

    @model_validator(mode="after")
    def _check_cross_field_rules(self, info: ValidationInfo):
        network_type = self.network_type
        context = info.context or {}
        read_only_or_delete = context.get("state") in ("deleted", "gathered")
        if not read_only_or_delete and context.get("default_network_type") == NetworkType.EXTERNAL_CONNECTIVITY.value:
            supported = {"network_name", "network_id", "vlan_id", "vlan_name", "network_mode", "vrf_name", "attach", "deploy"}
            unsupported = self.model_fields_set - supported
            if self.network_mode not in (None, NetworkMode.LAYER2.value):
                unsupported.add("network_mode")
            if self.vrf_name not in (None, "NA"):
                unsupported.add("vrf_name")
            invalid = sorted(field for field in unsupported if getattr(self, field, None) is not None)
            if invalid:
                raise ValueError("External Networks support only L2 definitions; unsupported properties: " + ", ".join(invalid))
            self._check_external_attachment_fields()
        if not read_only_or_delete and self.x_connect and self.network_mode in (NetworkMode.LAYER3.value, NetworkMode.LAYER2_WITH_VRF.value):
            raise ValueError("x_connect is only valid for layer2 networks")
        if not read_only_or_delete and (
            self.network_mode in (NetworkMode.LAYER3.value, NetworkMode.LAYER2_WITH_VRF.value)
            and network_type != NetworkType.USER_DEFINED.value
            and not (self.vrf_name or context.get("existing_vrf_name"))
        ):
            raise ValueError("vrf_name is required for layer3 and layer2WithVrf networks")
        self._check_trm_rules(defer_omitted=context.get("state") == "merged")
        self._check_netflow_rules(defer_omitted=context.get("state") == "merged")
        if self.vlan_network_type is not None or not context.get("defer_omitted_vlan_network_type"):
            self._check_vlan_network_type_rules()
            self._check_attachment_interface_modes()
        if not read_only_or_delete and self.network_mode == NetworkMode.LAYER2.value:
            rejected_fields = [
                field
                for field in _L3_NETWORK_MODE_INTENT_FIELDS & self.model_fields_set
                if getattr(self, field, None) is not None and not (field == "vrf_name" and self.vrf_name == "NA")
            ]
            if rejected_fields:
                raise ValueError("layer2 networks do not support L3 properties: " + ", ".join(sorted(rejected_fields)))
        return self

    def _check_external_attachment_fields(self) -> None:
        unsupported = []
        for attach_index, attachment in enumerate(self.attach or []):
            attach_path = f"attach[{attach_index}]"
            if attachment.attachment_options is not None:
                unsupported.append(f"{attach_path}.attachment_options")
            for interface_index, interface in enumerate(attachment.interfaces or []):
                for field in ("interface_group_name", "mapping_type", "customer_vlan"):
                    if getattr(interface, field) is not None:
                        unsupported.append(f"{attach_path}.interfaces[{interface_index}].{field}")
        if unsupported:
            raise ValueError("External Connectivity Network attachments do not support: " + ", ".join(unsupported))

    def _check_trm_rules(self, *, defer_omitted: bool = False) -> None:
        if defer_omitted and "trm_enable" not in self.model_fields_set:
            return
        NetworkChildConfigModel._validate_igmp_trm_binding(
            igmp_version=self.igmp_version,
            trm_enable=self.trm_enable,
        )

    def _check_netflow_rules(self, *, defer_omitted: bool = False) -> None:
        if not defer_omitted or "netflow_enable" in self.model_fields_set:
            NetworkChildConfigModel._validate_netflow_monitor_bindings(
                netflow_enable=self.netflow_enable,
                vlan_netflow_monitor=self.vlan_netflow_monitor,
                interface_netflow_monitor=self.interface_netflow_monitor,
            )
        if self.interface_netflow_monitor is not None and self.network_mode == NetworkMode.LAYER2.value:
            raise ValueError("interface_netflow_monitor is not valid for layer2 networks")

    def _check_vlan_network_type_rules(self) -> None:
        vlan_network_type = self.vlan_network_type or "normal"
        if vlan_network_type == "normal":
            if self.primary_network_id is not None:
                raise ValueError("normal networks do not use primary_network_id")
            return
        if vlan_network_type == "privatePrimary":
            if self.primary_network_id is not None:
                raise ValueError("privatePrimary networks do not use primary_network_id")
            return
        if self.primary_network_id is None:
            raise ValueError(f"{vlan_network_type} requires primary_network_id")
        if self.network_mode == "layer3":
            raise ValueError(f"{vlan_network_type} networks do not support layer3 intent")

        disallowed_fields = {
            "vrf_name": None,
            "gateway_ipv4_address": None,
            "gateway_ipv6_address": None,
            "secondary_gateway_ipv4_collection": None,
            "secondary_gateway_ipv6_collection": None,
            "vlan_intf_desc": None,
            "mtu": 9216,
            "arp_suppression": False,
            "routing_tag": None,
            "dhcp_servers": None,
            "loopback_id": None,
            "igmp_version": None,
            "trm_enable": None,
            "ipv6_trm": None,
            "netflow_enable": False,
            "vlan_netflow_monitor": None,
            "interface_netflow_monitor": None,
            "gateway_on_border": None,
            "x_connect": None,
        }
        rejected_fields = []
        for field, default in disallowed_fields.items():
            if field in self.model_fields_set and getattr(self, field) != default:
                rejected_fields.append(field)
        if rejected_fields:
            raise ValueError(f"{vlan_network_type} networks support only PVLAN secondary fields: " f"{', '.join(sorted(rejected_fields))}")

    def _check_attachment_interface_modes(self) -> None:
        vlan_network_type = self.vlan_network_type or "normal"
        if vlan_network_type == "normal":
            allowed_modes = _NORMAL_NETWORK_INTERFACE_MODES
        elif vlan_network_type == "privatePrimary":
            allowed_modes = _PRIVATE_PRIMARY_INTERFACE_MODES
        else:
            allowed_modes = _PRIVATE_SECONDARY_INTERFACE_MODES

        for attachment in self.attach or []:
            for interface in attachment.interfaces or []:
                if interface.mode not in allowed_modes:
                    raise ValueError(
                        f"mode={interface.mode} is not valid for vlan_network_type={vlan_network_type}; " f"allowed modes: {', '.join(sorted(allowed_modes))}"
                    )


PARENT_CHILD_ONLY_NETWORK_FIELDS = (
    "x_connect",
    "multicast_group_address",
    "dhcp_servers",
    "loopback_id",
    "igmp_version",
    "trm_enable",
    "ipv6_trm",
    "netflow_enable",
    "vlan_netflow_monitor",
    "interface_netflow_monitor",
    "gateway_on_border",
)


class NetworkParentConfigModel(NetworkConfigModel):
    """Parent-fabric network config with child overrides."""

    child_fabric_config: list[NetworkChildConfigModel] | None = Field(default=None, alias="childFabricConfig")

    @model_validator(mode="before")
    @classmethod
    def _validate_child_only_top_level_fields(cls, data: Any, info: ValidationInfo) -> Any:
        """Reject misplaced child options in writes; ignore them in selectors.

        ## Raises

        ### ValueError

        - A child-only property is supplied at parent scope for a write.
        """
        if not isinstance(data, dict):
            return data
        filtered = dict(data)
        misplaced = []
        for field in PARENT_CHILD_ONLY_NETWORK_FIELDS:
            value = filtered.pop(field, None)
            alias_value = filtered.pop(cls.model_fields[field].alias, None)
            if value is not None or alias_value is not None:
                misplaced.append(field)
        if misplaced and (info.context or {}).get("state") not in ("gathered", "deleted"):
            raise ValueError("Child-only properties must be set under child_fabric_config on parent fabrics: " + ", ".join(misplaced))
        return filtered

    @model_validator(mode="after")
    def _check_child_network_mode_rules(self, info: ValidationInfo):
        if (info.context or {}).get("state") in ("gathered", "deleted"):
            return self
        for child in self.child_fabric_config or []:
            child.validate_network_mode(self.network_mode)
        return self

    @model_validator(mode="after")
    def _resolve_child_feature_dependencies(self, info: ValidationInfo):
        """
        # Summary

        Resolve child feature prerequisites from the child settings.

        ## Raises

        ### ValueError

        - A child dependency is set without enabling its feature on that child.
        """
        if (info.context or {}).get("state") in ("gathered", "deleted", "merged"):
            return self
        for child in self.child_fabric_config or []:
            if child.igmp_version is not None and child.trm_enable is not True:
                raise ValueError(f"child_fabric_config[{child.fabric_name}].igmp_version requires trm_enable=true on the child")
            monitors = [field for field in ("vlan_netflow_monitor", "interface_netflow_monitor") if getattr(child, field) is not None]
            if monitors and child.netflow_enable is not True:
                raise ValueError(f"child_fabric_config[{child.fabric_name}].{monitors[0]} requires netflow_enable=true on the child")
        return self
