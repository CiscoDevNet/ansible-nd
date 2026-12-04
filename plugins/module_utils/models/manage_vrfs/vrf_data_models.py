# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""VRF data models (API request/response representations for CRUD operations).

Based on OpenAPI schema for Nexus Dashboard Manage APIs v1.1.332.

Covers:
- GET /fabrics/{fabricName}/vrfPreInformation
- GET /fabrics/{fabricName}/vrfs
- POST /fabrics/{fabricName}/vrfs
- GET /fabrics/{fabricName}/vrfs/{vrfName}
- PUT /fabrics/{fabricName}/vrfs/{vrfName}
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any, ClassVar, Literal

from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import (
    Field,
    PrivateAttr,
    SecretStr,
    SerializationInfo,
    field_serializer,
    field_validator,
    model_validator,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel, secret_plain_value, serialize_secret_value
from ansible_collections.cisco.nd.plugins.module_utils.models.nested import (
    NDNestedModel,
)

from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.enums import (
    ConfigurationStatus,
    OperationStatus,
    VrfType,
    VXLAN_VRF_TYPES,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.validators import (
    VrfValidators,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.capabilities import VrfWriteCapabilities
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.vrf_template_keys import is_sensitive_vrf_template_key

# =============================================================================
# Nested / shared nested models
# =============================================================================


class MetadataCounts(NDNestedModel):
    """
    Pagination counts embedded in a list API response.

    Based on: components/schemas/MetadataCounts
    """

    identifiers: ClassVar[list[str]] = []
    total: int = Field(
        default=...,
        description="The total number of records",
    )
    remaining: int = Field(
        default=...,
        description="The remaining number of records",
    )


class Metadata(NDNestedModel):
    """
    Pagination metadata returned by list API calls.

    Based on: components/schemas/Metadata
    """

    identifiers: ClassVar[list[str]] = []
    counts: MetadataCounts | None = Field(
        default=None,
        description="Count information including total and remaining",
    )
    links: dict[str, str] | None = Field(
        default=None,
        description="Pagination link URLs (next, previous)",
    )


class TrmData(NDNestedModel):
    """
    TRM (Tenant Routed Multicast) configuration data.

    Based on: components/schemas/trmData (allOf: trmCommonFields,
    trmV4Fields, trmV6Fields, trmFlags)
    """

    identifiers: ClassVar[list[str]] = []
    # trmCommonFields
    mvpn_route_target_import: list[str] | None = Field(
        default=None,
        alias="mvpnRouteTargetImport",
        description="List of MVPN routes imports, NX-OS specific",
    )
    mvpn_route_target_export: list[str] | None = Field(
        default=None,
        alias="mvpnRouteTargetExport",
        description="List of MVPN routes exports, NX-OS specific",
    )
    mvpn_inter_as: bool | None = Field(
        default=False,
        alias="mvpnInterAs",
        description=("Use the inter-as keyword for MVPN address family routes " "to cross BGP AS boundaries. IOS XE specific"),
    )
    l3_vni_multicast_group: str | None = Field(
        default=None,
        alias="l3VniMulticastGroup",
        description="Underlay multicast address",
    )
    trm_on_bgw: bool | None = Field(
        default=False,
        alias="trmOnBgw",
        description="Enable TRM on border gateway multisite",
    )
    loopback_number: int | None = Field(
        default=None,
        alias="loopbackNumber",
        ge=0,
        le=1023,
        description="Identifier for the loopback interface",
    )
    # trmV4Fields
    v4_rp_absent: bool | None = Field(
        default=False,
        alias="v4RpAbsent",
        description=("There is no RP in TRMv4 as only SSM is used"),
    )
    v4_rp_external: bool | None = Field(
        default=False,
        alias="v4RpExternal",
        description="Is TRMv4 RP external to the fabric?",
    )
    v4_rp_address: str | None = Field(
        default=None,
        alias="v4RpAddress",
        description="IPv4 address for the RP",
    )
    v4_multicast_group: str | None = Field(
        default=None,
        alias="v4MulticastGroup",
        description="Multicast group for TRMv4",
    )
    # trmV6Fields
    v6_rp_absent: bool | None = Field(
        default=False,
        alias="v6RpAbsent",
        description=("There is no RP in TRMv6 as only SSM is used. NX-OS specific"),
    )
    v6_rp_external: bool | None = Field(
        default=False,
        alias="v6RpExternal",
        description=("Is RP external to the fabric in TRMv6? NX-OS specific"),
    )
    v6_rp_address: str | None = Field(
        default=None,
        alias="v6RpAddress",
        description="IPv6 address. NX-OS specific",
    )
    v6_multicast_group: str | None = Field(
        default=None,
        alias="v6MulticastGroup",
        description="Multicast group for TRMv6. NX-OS specific",
    )
    # trmFlags
    ipv4_trm: bool | None = Field(
        default=None,
        alias="ipv4Trm",
        description="Enable IPv4 tenant routed multicast",
    )
    ipv6_trm: bool | None = Field(
        default=None,
        alias="ipv6Trm",
        description="Enable IPv6 tenant routed multicast",
    )

    @field_validator("v4_rp_address", mode="before")
    @classmethod
    def validate_v4_rp_address(cls, v: str | None) -> str | None:
        return VrfValidators.validate_ipv4_address(v)

    @field_validator("l3_vni_multicast_group", "v4_multicast_group", mode="before")
    @classmethod
    def validate_ipv4_fields(cls, v: str | None) -> str | None:
        return VrfValidators.validate_ipv4_address(v)

    @field_validator("v6_rp_address", mode="before")
    @classmethod
    def validate_v6_rp_address(cls, v: str | None) -> str | None:
        return VrfValidators.validate_ipv6_address(v)

    @field_validator("v6_multicast_group", mode="before")
    @classmethod
    def validate_v6_multicast(cls, v: str | None) -> str | None:
        return VrfValidators.validate_cidrv6(v)


class VxlanCoreData(NDNestedModel):
    """
    VXLAN VRF core configuration data.

    Based on: components/schemas/vxlanCoreData
    """

    identifiers: ClassVar[list[str]] = []
    vrf_vlan_name: str | None = Field(
        default=None,
        alias="vrfVlanName",
        description="Name associated with the VLAN for the VRF",
    )
    vrf_interface_description: str | None = Field(
        default=None,
        alias="vrfInterfaceDescription",
        description="Description of the interface associated with the VRF",
    )
    vrf_description: str | None = Field(
        default=None,
        alias="vrfDescription",
        max_length=255,
        description="Description of the VRF",
    )
    mtu: int | None = Field(
        default=9216,
        ge=68,
        le=9216,
        description="MTU associated with the interface",
    )
    routing_tag: int | None = Field(
        default=12345,
        alias="routingTag",
        ge=0,
        le=4294967295,
        description="NX-OS specific",
    )
    vrf_route_map: str | None = Field(
        default="FABRIC-RMAP-REDIST-SUBNET",
        alias="vrfRouteMap",
        description=("Name of the route map applied to the VRF for controlling " "route redistribution"),
    )
    v6_vrf_route_map: str | None = Field(
        default="FABRIC-RMAP-REDIST-SUBNET",
        alias="v6VrfRouteMap",
        description=("If not set, redistribute direct route map will be used"),
    )
    max_bgp_paths: int | None = Field(
        default=1,
        alias="maxBgpPaths",
        ge=1,
        le=64,
        description="1-64 for NX-OS, 1-32 for IOS XE",
    )
    max_ibgp_paths: int | None = Field(
        default=2,
        alias="maxIbgpPaths",
        ge=1,
        le=64,
        description="1-64 for NX-OS, 1-32 for IOS XE",
    )
    ipv6_link_local: bool | None = Field(
        default=True,
        alias="ipv6LinkLocal",
        description=("Enables IPv6 link-local option under VRF SVI. " "Not applicable to L3VNI without VLAN config. NX-OS specific"),
    )
    route_distinguisher_id: int | None = Field(
        default=None,
        alias="routeDistinguisherId",
        ge=0,
        le=65535,
        description="VRF route distinguisher ID on IOS XE",
    )
    disable_rt_auto: bool | None = Field(
        default=False,
        alias="disableRtAuto",
        description=("Applicable to IPv4, IPv6 VPN/EVPN/MVPN. RtAuto automatically " "assigns route targets to VPNs"),
    )
    route_target_import: list[str] | None = Field(
        default_factory=list,
        alias="routeTargetImport",
        description="List of VPN import route targets",
    )
    route_target_export: list[str] | None = Field(
        default_factory=list,
        alias="routeTargetExport",
        description="List of VPN export route targets",
    )
    evpn_route_target_import: list[str] | None = Field(
        default_factory=list,
        alias="evpnRouteTargetImport",
        description="List of EVPN import route targets",
    )
    evpn_route_target_export: list[str] | None = Field(
        default_factory=list,
        alias="evpnRouteTargetExport",
        description="List of EVPN export route targets",
    )


class VxlanFabricInstance(NDNestedModel):
    """
    Fabric instance fields for a VXLAN VRF.

    Based on: components/schemas/vxlanFabricInstance
    These fields are not applicable to fabric groups.
    """

    identifiers: ClassVar[list[str]] = []
    l3_vni_without_vlan: bool | None = Field(
        default=False,
        alias="l3VniWithoutVlan",
        description=("L3 VNI configuration without VLAN configuration. " "NX-OS specific"),
    )
    bgp_best_path_relax: bool | None = Field(
        default=False,
        alias="bgpBestPathRelax",
        description=("Allow multipath when remote BGP peers have different ASN. " "NX-OS specific"),
    )
    bgp_log_neighbor_change: bool | None = Field(
        default=False,
        alias="bgpLogNeighborChange",
        description="Log messages for BGP neighbor up/down event",
    )
    enable_vrf_vpn_route_leaking: bool | None = Field(
        default=False,
        alias="enableVrfVpnRouteLeaking",
        description="Enable bidirectional VRF-to-VPN route leaking on NX-OS border switches",
    )
    bgp_allow_as_in: bool | None = Field(
        default=False,
        alias="bgpAllowAsIn",
        description=("Accept AS-path even if it contains ASN configured on this " "border switch. VRF Lite specific."),
    )
    bgp_allow_as_in_num: int | None = Field(
        default=3,
        alias="bgpAllowAsInNum",
        ge=1,
        le=10,
        description=("Number of occurrences of ASN allowed in the AS-path. " "VRF Lite specific."),
    )
    bgp_as_override: bool | None = Field(
        default=False,
        alias="bgpAsOverride",
        description=("Override matching ASN while sending a BGP update. " "VRF Lite specific."),
    )
    bgp_disable_peer_as_check: bool | None = Field(
        default=False,
        alias="bgpDisablePeerAsCheck",
        description=("Disable checking of peer ASN while advertising route to that " "BGP peer. NX-OS specific. VRF Lite specific."),
    )
    bgp_soft_reconfig_always: bool | None = Field(
        default=False,
        alias="bgpSoftReconfigAlways",
        description=("Allow inbound soft reconfiguration always. VRF Lite specific."),
    )
    advertise_host_route: bool | None = Field(
        default=False,
        alias="advertiseHostRoute",
        description=("Flag to control advertisement of /32 and /128 routes " "to edge routers"),
    )
    advertise_default_route: bool | None = Field(
        default=True,
        alias="advertiseDefaultRoute",
        description=("Flag to control advertisement of default route internally"),
    )
    configure_static_default_route: bool | None = Field(
        default=True,
        alias="configureStaticDefaultRoute",
        description="Flag to control static default route configuration",
    )
    bgp_password: SecretStr | None = Field(
        default=None,
        alias="bgpPassword",
        min_length=4,
        max_length=32,
        description="VRF Lite BGP neighbor password",
        json_schema_extra={"secret": True},
    )
    bgp_password_key_type: str | None = Field(
        default="3des",
        alias="bgpPasswordKeyType",
        description=("Represents the BGP password key type. " "Required if BGP authentication is enabled"),
    )
    netflow: bool | None = Field(
        default=False,
        description=("For netflow on VRF-LITE sub-interface. " "Supported only if netflow is enabled on fabric"),
    )
    netflow_monitor: str | None = Field(
        default=None,
        alias="netflowMonitor",
        description=("For NX-OS only. Required when netflow is enabled"),
    )
    stretch: str | None = Field(
        default=None,
        description="Border gateway list name",
    )
    trm_data: TrmData | None = Field(
        default=None,
        alias="trmData",
        description="TRM configuration data",
    )

    @field_validator("bgp_password_key_type", mode="before")
    @classmethod
    def validate_bgp_key_type(cls, v: str | None) -> str | None:
        return VrfValidators.validate_bgp_passwd_encrypt(v)

    @field_serializer("bgp_password")
    def _serialize_bgp_password(self, value, info: SerializationInfo):
        return serialize_secret_value(value, info)


class SecurityGroupData(NDNestedModel):
    """
    Security group configuration within a VRF.

    Based on: components/schemas/securityGroupData
    """

    identifiers: ClassVar[list[str]] = []
    default_security_action: Literal["unenforcedOrNone", "enforcedPermit", "enforcedDeny"] | None = Field(
        default=None,
        alias="defaultSecurityAction",
        description=(
            "Type of enforcement. Use 'unenforcedOrNone' if security " "groups are not enabled for the fabric. Only applicable to " "vxlan type fabrics."
        ),
    )
    default_security_group_tag: int | None = Field(
        default=None,
        alias="defaultSecurityGroupTag",
        ge=16,
        le=65535,
        description=("Tag ID for the default security group. Applicable only if " "security groups are enabled and enforced."),
    )


class L4l7ServiceData(NDNestedModel):
    """
    L4L7 service configuration schema.

    Based on: components/schemas/l4l7ServiceData
    """

    identifiers: ClassVar[list[str]] = []
    service_config: dict[str, str] | None = Field(
        default=None,
        alias="serviceConfig",
        description="Service configuration in JSON format",
    )
    service_epbr_config: dict[str, str] | None = Field(
        default=None,
        alias="serviceEpbrConfig",
        description="ePBR service configuration in JSON format",
    )


# =============================================================================
# Top-level VRF data models
# =============================================================================


class VrfDataModel(NDBaseModel):
    """
    Schema for a VRF object as returned/sent by list, get, create, and
    replace VRF endpoints.

    Based on: components/schemas/vrfCommon + vxlanVrfBase +
              securityGroupData + vxlanVrfProperties
    Path: GET/POST /fabrics/{fabricName}/vrfs
          GET/PUT  /fabrics/{fabricName}/vrfs/{vrfName}

    Note: ``vrfSchema`` is a discriminated oneOf over 12 VRF types
    (discriminator: ``vrfType``). This model covers the common fields
    shared across all types (``vrfCommon``) plus the VXLAN-specific base
    fields (``vxlanVrfBase`` + ``securityGroupData``).  The type-specific
    ``coreData`` and ``fabricData`` are captured as typed nested models
    (``VxlanCoreData``, ``VxlanFabricInstance``) for the standard VXLAN
    variant; for other types they are accepted as free-form dicts.
    Config and response factories select ``ExternalVrfDataModel`` for the
    External types so their empty-description default stays type-specific.
    """

    identifiers: ClassVar[list[str]] = ["vrf_name", "fabric_name"]
    identifier_strategy: ClassVar[Literal["single", "composite", "hierarchical", "singleton"] | None] = "composite"
    exclude_from_diff: ClassVar[set[str]] = {"vrf_status"}
    payload_exclude_fields: ClassVar[set[str]] = {"vrf_status"}
    reverse_diff_exclude: ClassVar[set[str]] = {"defaultSecurityGroupTag"}
    reverse_diff_defaults: ClassVar[dict[str, Any]] = {"defaultSecurityAction": "unenforcedOrNone"}
    _write_capabilities: VrfWriteCapabilities | None = PrivateAttr(default=None)

    @property
    def write_capabilities(self) -> VrfWriteCapabilities | None:
        """The runtime write contract; absent on models used outside a workflow."""
        return self._write_capabilities

    def set_write_capabilities(self, capabilities: VrfWriteCapabilities) -> None:
        """Bind cached capability metadata without changing observed field values."""
        self._write_capabilities = capabilities

    def to_payload(self, **kwargs) -> dict[str, Any]:
        """Export only fields writable on this target's known release."""
        data = super().to_payload(**kwargs)
        if self._write_capabilities is not None:
            self._write_capabilities.filter_fields(data)
        return data

    # vrfCommon required fields
    fabric_name: str = Field(
        default=...,
        alias="fabricName",
        description="Name of the fabric",
    )
    vrf_name: str = Field(
        default=...,
        alias="vrfName",
        max_length=94,
        description=("Name of the VRF. For multi-tenant environments, use the " "format tenantName~vrfName."),
    )
    description: str | None = Field(
        default=None,
        max_length=255,
        description="Top-level description for External VRFs",
    )
    # vrfCommon optional fields
    vrf_status: ConfigurationStatus | None = Field(
        default=None,
        alias="vrfStatus",
        description="Configuration deployment status (read-only)",
    )
    tenant_name: str | None = Field(
        default=None,
        alias="tenantName",
        description="Name of the tenant (multi-tenant)",
    )
    # vxlanVrfBase fields
    vrf_id: int | None = Field(
        default=None,
        alias="vrfId",
        ge=1,
        le=16777214,
        description="ID of the VRF",
    )
    vlan_id: int | None = Field(
        default=None,
        alias="vlanId",
        ge=2,
        le=4094,
        description="VLAN identifier. Must be between 2 and 4094.",
    )
    vrf_type: str | None = Field(
        default=VrfType.VXLAN_IBGP.value,
        alias="vrfType",
        description="Type of VRF (discriminator for vrfSchema)",
    )
    service_vrf_template_name: str | None = Field(
        default=None,
        alias="serviceVrfTemplateName",
        description="Service VRF template name for userDefined VRFs",
    )
    vrf_template_name: str | None = Field(
        default=None,
        alias="vrfTemplateName",
        description="VRF template name for userDefined VRFs",
    )
    vrf_extension_template_name: str | None = Field(
        default=None,
        alias="vrfExtensionTemplateName",
        description="VRF extension template name for userDefined VRFs",
    )
    vrf_template_config: dict[str, str] | None = Field(
        default=None,
        alias="vrfTemplateConfig",
        description=("Template parameter values for userDefined VRFs. Schema requires " "a JSON object with string values"),
        json_schema_extra={"sensitive_container": True},
    )
    core_data: Any | None = Field(
        default=None,
        alias="coreData",
        description=("VRF core data. For VXLAN VRFs this is ``VxlanCoreData``; " "for other types this is a free-form object."),
    )
    fabric_data: Any | None = Field(
        default=None,
        alias="fabricData",
        description=("Fabric-instance data. For VXLAN VRFs this is " "``VxlanFabricInstance``; for other types a free-form object."),
    )
    service_data: L4l7ServiceData | None = Field(
        default=None,
        alias="serviceData",
        description="L4L7 service configuration",
    )
    # securityGroupData fields
    default_security_action: Literal["unenforcedOrNone", "enforcedPermit", "enforcedDeny"] | None = Field(
        default=None,
        alias="defaultSecurityAction",
        description=(
            "Type of enforcement. Use 'unenforcedOrNone' if security " "groups are not enabled for the fabric. Only applicable to " "vxlan type fabrics."
        ),
    )
    default_security_group_tag: int | None = Field(
        default=None,
        alias="defaultSecurityGroupTag",
        ge=16,
        le=65535,
        description=("Tag ID for the default security group. Applicable only if " "security groups are enabled and enforced."),
    )

    @field_validator("vrf_name", mode="before")
    @classmethod
    def validate_vrf_name(cls, v: str) -> str:
        return VrfValidators.require_vrf_name(v)

    @field_validator("vrf_type", mode="before")
    @classmethod
    def validate_vrf_type(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = str(v).strip()
        if v not in VrfType.choices():
            raise ValueError(f"vrfType must be one of {VrfType.choices()}, got: {v}")
        return v

    @classmethod
    def from_config(cls, ansible_config: dict[str, Any], **kwargs) -> "VrfDataModel":
        """Select the concrete VRF model from the prepared configuration's type."""
        if cls is VrfDataModel:
            model_cls = _VRF_MODEL_BY_TYPE.get(ansible_config.get("vrf_type") or ansible_config.get("vrfType"))
            if model_cls is not None:
                return model_cls.from_config(ansible_config, **kwargs)
        return super().from_config(ansible_config, **kwargs)

    @classmethod
    def from_response(cls, response: dict[str, Any], **kwargs) -> "VrfDataModel":
        """Select the same concrete VRF model for controller readback."""
        if cls is VrfDataModel:
            model_cls = _VRF_MODEL_BY_TYPE.get(response.get("vrfType") or response.get("vrf_type"))
            if model_cls is not None:
                return model_cls.from_response(response, **kwargs)
        return super().from_response(response, **kwargs)

    @classmethod
    def get_argument_spec(cls) -> dict[str, Any]:
        """Return the Ansible argument spec for gathered-output pruning."""
        from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_argument_specs import (
            vrf_parent_argument_spec,
            vrf_standalone_argument_spec,
        )

        return dict(config=dict(type="list", elements="dict", options={**vrf_parent_argument_spec(), **vrf_standalone_argument_spec()}))

    def to_gathered_config(self, **kwargs) -> dict[str, Any]:
        """Return a replay-safe public config shape for gathered output."""
        data = self._public_config_with_bgp_key_type(**kwargs)
        # Without the omitted password, the key type alone fails the bgp_password/bgp_passwd_encrypt pair check on
        # replay. Replaced/overridden restore both from ND (prepare_for_replacement); merged leaves both untouched.
        data.pop("bgp_passwd_encrypt", None)
        return data

    def _public_config_with_bgp_key_type(self, **kwargs) -> dict[str, Any]:
        """Gathered shape that still carries ``bgp_passwd_encrypt``, for the coordinator's effective-config checks."""
        data = self.to_config(**kwargs)
        description = data.pop("description", None)
        if self.vrf_type in (VrfType.EXTERNAL_CONNECTIVITY.value, VrfType.VXLAN_EXTERNAL.value) and description is not None:
            data["vrf_description"] = description
        core_data = data.pop("core_data", None)
        fabric_data = data.pop("fabric_data", None)
        for key in ("fabric_name", "vrf_status", "tenant_name", "service_data", "vrf_type"):
            data.pop(key, None)

        self._flatten_core_data(data, core_data)
        self._flatten_fabric_data(data, fabric_data)
        # Write-only in gathered output: ND may echo bgpPassword, but replaying the
        # display placeholder would send it as the real password. Omit the key so
        # gather-and-reapply stays idempotent and does not leak the value.
        data.pop("bgp_password", None)
        self._omit_sensitive_containers_in_mapping(data)
        return data

    @classmethod
    def collect_secret_values(cls, config_item: dict[str, Any]) -> set[str]:
        """Include playbook-shaped and fabric_data-nested BGP passwords.

        ``fabric_data`` is typed as ``Any``, so the generic nested-model walk
        cannot see ``bgpPassword``. Playbook config keeps the field at the top
        level or under ``child_fabric_config``.
        """
        values = super().collect_secret_values(config_item)
        if not isinstance(config_item, dict):
            return values
        values.update(VxlanFabricInstance.collect_secret_values(config_item))
        fabric = config_item.get("fabric_data") or config_item.get("fabricData") or {}
        if isinstance(fabric, dict):
            values.update(VxlanFabricInstance.collect_secret_values(fabric))
        for child in config_item.get("child_fabric_config") or config_item.get("childFabricConfig") or []:
            if isinstance(child, dict):
                values.update(VxlanFabricInstance.collect_secret_values(child))
        for attach in config_item.get("attach") or []:
            if isinstance(attach, dict):
                values.update(NDBaseModel._secret_strings(attach.get("freeform_config") or attach.get("extraConfig")))  # pylint: disable=protected-access
        return values

    @classmethod
    def secret_value_keys(cls) -> frozenset[str]:
        """Include the bgpPassword keys that live inside free-form ``fabric_data``."""
        return super().secret_value_keys() | VxlanFabricInstance.secret_value_keys()

    def collect_model_secret_values(self) -> set[str]:
        """Include GET-echoed bgpPassword stored in dict or nested fabric_data."""
        values = super().collect_model_secret_values()
        fabric = self.fabric_data
        if isinstance(fabric, dict):
            values.update(VxlanFabricInstance.collect_secret_values(fabric))
        elif isinstance(fabric, NDBaseModel):
            values.update(fabric.collect_model_secret_values())
        return values

    def _dump_config(self, *, mask_secrets: bool, **kwargs) -> dict[str, Any]:
        """Mask bgp_password inside free-form fabric_data dicts as well."""
        data = super()._dump_config(mask_secrets=mask_secrets, **kwargs)
        if mask_secrets:
            fabric = data.get("fabric_data")
            if isinstance(fabric, dict):
                VxlanFabricInstance.mask_secrets_in_mapping(fabric)
        return data

    @field_serializer("fabric_data", mode="wrap")
    def _serialize_fabric_data(self, value, handler, info: SerializationInfo):
        """Mask bgpPassword in free-form ``fabric_data`` for every dump except the private payload and internal ones."""
        data = handler(value)
        if isinstance(data, dict) and (info.context or {}).get("mode") not in ("payload", "internal"):
            data = dict(data)
            VxlanFabricInstance.mask_secrets_in_mapping(data)
        return data

    def __repr_args__(self):
        for name, value in super().__repr_args__():
            if name == "fabric_data" and isinstance(value, dict):
                value = dict(value)
                VxlanFabricInstance.mask_secrets_in_mapping(value)
            yield name, value

    def _fabric_bgp_password(self) -> str | None:
        """Return the BGP password from typed or dict fabric_data."""
        fabric = self.fabric_data
        if isinstance(fabric, VxlanFabricInstance):
            value = fabric.bgp_password
        elif isinstance(fabric, dict):
            value = fabric.get("bgp_password", fabric.get("bgpPassword"))
        else:
            return None
        value = secret_plain_value(value)
        if value is None or value == "":
            return None
        return str(value)

    def _has_explicit_bgp_password(self) -> bool:
        """True when the proposed model carries a non-empty BGP password."""
        return self._fabric_bgp_password() is not None

    def prepare_for_replacement(self, existing: NDBaseModel) -> NDBaseModel:
        """
        # Summary

        Keep the controller's BGP password and userDefined template config when a replaced/overridden proposal omits them.

        Supplying ``bgp_password`` requests that credential; omitting it preserves the one on ND, as in merged state. The
        password and its key type are copied together so the full PUT re-sends ND's own value instead of clearing it.

        For userDefined VRFs, an omitted ``vrf_template_config`` keeps ND's whole mapping, and a supplied mapping keeps
        ND's sensitive entries it leaves out, since gathered output omits them. An explicit ``{}`` clears it.

        ## Raises

        - `TypeError` if `existing` is not a `VrfDataModel`.
        """
        candidate = super().prepare_for_replacement(existing)
        template_config = candidate._preserved_template_config(existing)  # pylint: disable=protected-access
        if template_config is not None:
            if candidate is self:
                candidate = self.model_copy(deep=True)
            candidate.vrf_template_config = template_config
        password = existing._fabric_bgp_password()  # pylint: disable=protected-access
        if password is None or candidate._has_explicit_bgp_password():  # pylint: disable=protected-access
            return candidate
        existing_fabric = existing.fabric_data
        if isinstance(existing_fabric, VxlanFabricInstance):
            key_type = existing_fabric.bgp_password_key_type
        elif isinstance(existing_fabric, dict):
            key_type = existing_fabric.get("bgpPasswordKeyType", existing_fabric.get("bgp_password_key_type"))
        else:
            key_type = None
        fabric = candidate.fabric_data
        if isinstance(fabric, VxlanFabricInstance):
            fabric.bgp_password = SecretStr(password)
            if key_type is not None:
                fabric.bgp_password_key_type = key_type
        else:
            fabric = dict(fabric) if isinstance(fabric, dict) else {}
            fabric["bgpPassword"] = password
            if key_type is not None:
                fabric["bgpPasswordKeyType"] = key_type
            candidate.fabric_data = fabric
        return candidate

    def _preserved_template_config(self, existing: "VrfDataModel") -> dict[str, str] | None:
        """Template config to send after preserving ND's values, or ``None`` when the proposal stands as is."""
        current = existing.vrf_template_config
        if not current or existing.vrf_type != VrfType.USER_DEFINED.value or self.vrf_type not in (None, VrfType.USER_DEFINED.value):
            return None
        proposed = self.vrf_template_config
        if proposed is None:
            return dict(current)
        missing = {key: value for key, value in current.items() if key not in proposed and self._is_sensitive_container_key(key)}
        if not proposed or not missing:
            return None
        return {**proposed, **missing}

    def get_diff(self, other: NDBaseModel, exclude_unset: bool = False) -> bool:
        """Compare public fields, then BGP passwords privately.

        Tagged secrets are stripped from public diff output. ND still echoes
        bgpPassword, so the same value must remain idempotent and a new value
        must still count as an update.
        """
        public_match = super().get_diff(other, exclude_unset=exclude_unset)
        if not public_match:
            return False
        if not isinstance(other, VrfDataModel):
            return public_match
        if exclude_unset and not other._has_explicit_bgp_password():  # pylint: disable=protected-access
            return True
        return self._fabric_bgp_password() == other._fabric_bgp_password()

    def to_diff_dict(self, **kwargs) -> dict[str, Any]:
        """Compare cleared route targets without expanding sparse intent."""
        data = super().to_diff_dict(**kwargs)
        fabric = data.get("fabricData")
        if isinstance(fabric, dict):
            fabric.pop("bgpPassword", None)
            fabric.pop("bgp_password", None)
        if self.vrf_type in VXLAN_VRF_TYPES and not kwargs.get("exclude_unset", False):
            core = data.get("coreData") or {}
            data["coreData"] = core
            for name, field in VxlanCoreData.model_fields.items():
                if field.default_factory is list:
                    alias = field.alias or name
                    if core.get(alias) is None:
                        core[alias] = field.get_default(call_default_factory=True)
            fabric = data.get("fabricData") or {}
            data["fabricData"] = fabric
            trm = fabric.get("trmData") or {}
            fabric["trmData"] = trm
            for key in ("mvpnRouteTargetImport", "mvpnRouteTargetExport"):
                if trm.get(key) is None:
                    trm[key] = []
        self.normalize_no_vlan(data)
        if self._write_capabilities is not None:
            self._write_capabilities.filter_fields(data)
        return data

    @staticmethod
    def normalize_no_vlan(data: dict[str, Any]) -> None:
        """Remove SVI fields that ND may echo on a no-VLAN VRF."""
        fabric_data = data.get("fabricData") or {}
        if not isinstance(fabric_data, dict) or fabric_data.get("l3VniWithoutVlan") is not True:
            return
        data.pop("vlanId", None)
        core_data = data.get("coreData")
        if isinstance(core_data, dict):
            for key in ("vrfVlanName", "vrfInterfaceDescription", "mtu", "ipv6LinkLocal"):
                core_data.pop(key, None)
            if not core_data:
                data.pop("coreData", None)

    def merge(self, other: "VrfDataModel") -> "VrfDataModel":
        """Preserve omitted VXLAN core and fabric values in sparse merges."""
        if not isinstance(other, type(self)):
            return super().merge(other)
        merged = other.model_copy(deep=True)
        for field_name in ("core_data", "fabric_data"):
            current = getattr(self, field_name)
            update = getattr(merged, field_name)
            if field_name in merged.model_fields_set and isinstance(current, dict) and isinstance(update, dict):
                setattr(merged, field_name, self._merge_nested_data(current, update))
        result = super().merge(merged)
        if self.vrf_type in VXLAN_VRF_TYPES and isinstance(self.fabric_data, dict):
            supplied = other.fabric_data if isinstance(other.fabric_data, dict) else {}
            self._prune_inherited_trm(self.fabric_data, supplied)
            if supplied.get("netflow") is False and "netflowMonitor" not in supplied:
                self.fabric_data.pop("netflowMonitor", None)
        return result

    def merge_would_change(self, other: "VrfDataModel") -> bool:
        """Include conditional TRM clears in sparse comparison."""
        if super().merge_would_change(other):
            return True
        if self.vrf_type not in VXLAN_VRF_TYPES:
            return False
        supplied = other.fabric_data if isinstance(other.fabric_data, dict) else {}
        trm = supplied.get("trmData") if isinstance(supplied.get("trmData"), dict) else {}
        if not any(field in trm for field in ("v4RpAbsent", "v6RpAbsent", "ipv4Trm", "ipv6Trm")) and supplied.get("netflow") is not False:
            return False
        candidate = self.model_copy(deep=True)
        candidate.merge(other)
        return candidate.to_diff_dict() != self.to_diff_dict()

    @classmethod
    def _merge_nested_data(cls, current: dict[str, Any], update: dict[str, Any]) -> dict[str, Any]:
        result = deepcopy(current)
        for key, value in update.items():
            result[key] = cls._merge_nested_data(result[key], value) if isinstance(result.get(key), dict) and isinstance(value, dict) else value
        return result

    @staticmethod
    def _prune_inherited_trm(fabric: dict[str, Any], supplied: dict[str, Any]) -> None:
        trm = fabric.get("trmData")
        if not isinstance(trm, dict):
            return
        intent = supplied.get("trmData") if isinstance(supplied.get("trmData"), dict) else {}

        def drop_inherited(*fields: str) -> None:
            for field in fields:
                if field not in intent and trm.get(field) is not False:
                    trm.pop(field, None)

        if intent.get("v4RpAbsent") is True:
            drop_inherited("v4RpExternal", "v4RpAddress")
        if intent.get("v6RpAbsent") is True:
            drop_inherited("v6RpExternal", "v6RpAddress")
        if intent.get("ipv4Trm") is False:
            drop_inherited("v4RpAbsent", "v4RpExternal", "v4RpAddress", "v4MulticastGroup")
        if intent.get("ipv6Trm") is False:
            drop_inherited("v6RpAbsent", "v6RpExternal", "v6RpAddress", "v6MulticastGroup")
        if ("ipv4Trm" in intent or "ipv6Trm" in intent) and not (trm.get("ipv4Trm") or trm.get("ipv6Trm")):
            drop_inherited(
                "loopbackNumber",
                "l3VniMulticastGroup",
                "trmOnBgw",
                "mvpnInterAs",
                "mvpnRouteTargetImport",
                "mvpnRouteTargetExport",
            )

    def _scrub_reverse_diff_dict(self, data: dict[str, Any]) -> None:
        super()._scrub_reverse_diff_dict(data)
        if self.vrf_type not in VXLAN_VRF_TYPES:
            return
        core = data.get("coreData")
        if isinstance(core, dict):
            self._drop_model_defaults(core, VxlanCoreData)
            if not core:
                data.pop("coreData", None)
        fabric = data.get("fabricData")
        if isinstance(fabric, dict):
            trm = fabric.get("trmData")
            if isinstance(trm, dict):
                self._drop_model_defaults(trm, TrmData)
                for key in ("ipv4Trm", "ipv6Trm"):
                    if trm.get(key) is False:
                        trm.pop(key)
                if not trm:
                    fabric.pop("trmData", None)
            self._drop_model_defaults(fabric, VxlanFabricInstance)
            if not fabric:
                data.pop("fabricData", None)

    @staticmethod
    def _drop_model_defaults(data: dict[str, Any], model_cls: type[NDNestedModel]) -> None:
        for name, field in model_cls.model_fields.items():
            alias = field.alias or name
            if alias in data and data[alias] == field.get_default(call_default_factory=True):
                data.pop(alias)

    @classmethod
    def _flatten_core_data(cls, data: dict[str, Any], core_data: Any) -> None:
        core = cls._nested_config(core_data)
        if not core:
            return
        for target, *source in (
            ("vrf_vlan_name", "vrf_vlan_name", "vrfVlanName"),
            ("vrf_intf_desc", "vrf_interface_description", "vrfInterfaceDescription"),
            ("vrf_description", "vrf_description", "vrfDescription"),
            ("vrf_int_mtu", "mtu"),
            ("loopback_route_tag", "routing_tag", "routingTag"),
            ("redist_direct_rmap", "vrf_route_map", "vrfRouteMap"),
            ("v6_redist_direct_rmap", "v6_vrf_route_map", "v6VrfRouteMap"),
            ("max_bgp_paths", "max_bgp_paths", "maxBgpPaths"),
            ("max_ibgp_paths", "max_ibgp_paths", "maxIbgpPaths"),
            ("ipv6_linklocal_enable", "ipv6_link_local", "ipv6LinkLocal"),
            ("route_distinguisher_id", "route_distinguisher_id", "routeDistinguisherId"),
            ("disable_rt_auto", "disable_rt_auto", "disableRtAuto"),
            ("import_vpn_rt", "route_target_import", "routeTargetImport"),
            ("export_vpn_rt", "route_target_export", "routeTargetExport"),
            ("import_evpn_rt", "evpn_route_target_import", "evpnRouteTargetImport"),
            ("export_evpn_rt", "evpn_route_target_export", "evpnRouteTargetExport"),
        ):
            cls._copy_if_present(data, core, target, *source)

    @classmethod
    def _flatten_fabric_data(cls, data: dict[str, Any], fabric_data: Any) -> None:
        fabric = cls._nested_config(fabric_data)
        if not fabric:
            return
        for target, *source in (
            ("l3vni_wo_vlan", "l3_vni_without_vlan", "l3VniWithoutVlan"),
            ("bgp_best_path_relax", "bgp_best_path_relax", "bgpBestPathRelax"),
            ("bgp_log_neighbor_change", "bgp_log_neighbor_change", "bgpLogNeighborChange"),
            ("enable_vrf_vpn_route_leaking", "enable_vrf_vpn_route_leaking", "enableVrfVpnRouteLeaking"),
            ("bgp_allow_as_in", "bgp_allow_as_in", "bgpAllowAsIn"),
            ("bgp_allow_as_in_num", "bgp_allow_as_in_num", "bgpAllowAsInNum"),
            ("bgp_as_override", "bgp_as_override", "bgpAsOverride"),
            ("bgp_disable_peer_as_check", "bgp_disable_peer_as_check", "bgpDisablePeerAsCheck"),
            ("bgp_soft_reconfig_always", "bgp_soft_reconfig_always", "bgpSoftReconfigAlways"),
            ("adv_host_routes", "advertise_host_route", "advertiseHostRoute"),
            ("adv_default_routes", "advertise_default_route", "advertiseDefaultRoute"),
            ("static_default_route", "configure_static_default_route", "configureStaticDefaultRoute"),
            ("bgp_password", "bgp_password", "bgpPassword"),
            ("bgp_passwd_encrypt", "bgp_password_key_type", "bgpPasswordKeyType"),
            ("netflow_enable", "netflow"),
            ("nf_monitor", "netflow_monitor", "netflowMonitor"),
        ):
            cls._copy_if_present(data, fabric, target, *source)

        trm_data = cls._nested_config(fabric.get("trm_data") or fabric.get("trmData"))
        for target, *source in (
            ("no_rp", "v4_rp_absent", "v4RpAbsent"),
            ("rp_external", "v4_rp_external", "v4RpExternal"),
            ("rp_address", "v4_rp_address", "v4RpAddress"),
            ("v6_no_rp", "v6_rp_absent", "v6RpAbsent"),
            ("v6_rp_external", "v6_rp_external", "v6RpExternal"),
            ("v6_rp_address", "v6_rp_address", "v6RpAddress"),
            ("rp_loopback_id", "loopback_number", "loopbackNumber"),
            ("underlay_mcast_ip", "l3_vni_multicast_group", "l3VniMulticastGroup"),
            ("overlay_mcast_group", "v4_multicast_group", "v4MulticastGroup"),
            ("v6_overlay_mcast_group", "v6_multicast_group", "v6MulticastGroup"),
            ("mvpn_inter_as", "mvpn_inter_as", "mvpnInterAs"),
            ("trm_bgw_msite", "trm_on_bgw", "trmOnBgw"),
            ("import_mvpn_rt", "mvpn_route_target_import", "mvpnRouteTargetImport"),
            ("export_mvpn_rt", "mvpn_route_target_export", "mvpnRouteTargetExport"),
            ("trm_enable", "ipv4_trm", "ipv4Trm"),
            ("ipv6_trm", "ipv6_trm", "ipv6Trm"),
        ):
            cls._copy_if_present(data, trm_data, target, *source)

    @staticmethod
    def _nested_config(value: Any) -> dict[str, Any]:
        if value is None:
            return {}
        if hasattr(value, "to_config"):
            return value.to_config()
        if isinstance(value, dict):
            return dict(value)
        return {}

    @staticmethod
    def _copy_if_present(target: dict[str, Any], source: dict[str, Any], target_key: str, *source_keys: str) -> None:
        for source_key in source_keys:
            if source_key in source and source[source_key] is not None:
                target[target_key] = source[source_key]
                return

    @classmethod
    def _is_sensitive_container_key(cls, key: Any) -> bool:
        return is_sensitive_vrf_template_key(key)

    @field_validator("vrf_template_config", mode="before")
    @classmethod
    def validate_vrf_template_config(cls, v: dict[str, str] | None) -> dict[str, str] | None:
        if v is None:
            return None
        if not isinstance(v, dict):
            raise ValueError("vrfTemplateConfig must be a dictionary")
        bad = [key for key, value in v.items() if not isinstance(value, str)]
        if bad:
            raise ValueError("vrfTemplateConfig values must be strings for keys: " f"{', '.join(str(key) for key in bad)}")
        return v


class ExternalVrfDataModel(VrfDataModel):
    """External VRF state with required fabric identity and sparse descriptions.

    The inherited ``fabric_name`` field is required in POST and PUT bodies.
    ND 4.2.1/4.3.1 ``externalVrfBase`` omits ``fabricName``, but the controller
    requires it for both ``externalConnectivity`` and ``vxlanExternal`` VRFs.
    """

    vrf_type: Literal[VrfType.EXTERNAL_CONNECTIVITY, VrfType.VXLAN_EXTERNAL] = Field(alias="vrfType")
    # TODO(4.3.1) external-vrf-get-omits-empty-description: ND omits a cleared description from GET.
    description: str = Field(default="", max_length=255, description="Description of the External VRF")

    @model_validator(mode="before")
    @classmethod
    def normalize_null_read_description(cls, data: Any, info: Any) -> Any:
        """Treat defensive null readback as an omitted empty description."""
        if (info.context or {}).get("mode") == "response" and isinstance(data, dict) and "description" in data and data["description"] is None:
            data = dict(data)
            data.pop("description")
        return data

    def to_payload(self, **kwargs) -> dict[str, Any]:
        """Keep omitted defaults out of writes while retaining explicit clears."""
        kwargs.setdefault("exclude_unset", True)
        return super().to_payload(**kwargs)

    def to_config(self, **kwargs) -> dict[str, Any]:
        """Preserve observed field presence in public and gathered output."""
        kwargs.setdefault("exclude_unset", True)
        return super().to_config(**kwargs)


_VRF_MODEL_BY_TYPE = {
    VrfType.EXTERNAL_CONNECTIVITY.value: ExternalVrfDataModel,
    VrfType.VXLAN_EXTERNAL.value: ExternalVrfDataModel,
}


class VrfCreateRequestModel(NDBaseModel):
    """
    Request body for creating one or more VRFs in the specified fabric.

    Based on: POST /fabrics/{fabricName}/vrfs request body
    Schema: ``{ vrfs: vrfSchema[] }``
    """

    identifiers: ClassVar[list[str]] = []
    identifier_strategy: ClassVar[Literal["single", "composite", "hierarchical", "singleton"] | None] = "singleton"

    vrfs: list[VrfDataModel] = Field(
        default=...,
        min_length=1,
        description="List of VRFs to be created",
    )


class VrfCreate207StatusModel(NDNestedModel):
    """
    Status of a single VRF creation in a 207 multi-status response.

    Based on: components/schemas/vrfCreate207Status
    (allOf: schemas-multiStatusBase + vrfId)
    """

    identifiers: ClassVar[list[str]] = []
    vrf_name: str | None = Field(
        default=None,
        alias="vrfName",
        description="Name of the VRF",
    )
    status: OperationStatus | None = Field(
        default=None,
        description="Status of the VRF creation",
    )
    message: str | None = Field(
        default=None,
        description="Error message in case of VRF operation failure",
    )
    vrf_id: int | None = Field(
        default=None,
        alias="vrfId",
        description="The unique ID of the created VRF",
    )


class VrfCreateResponseModel(NDBaseModel):
    """
    207 multi-status response for bulk VRF creation.

    Based on: POST /fabrics/{fabricName}/vrfs response
    Schema: ``{ results: vrfCreate207Status[] }``
    """

    identifiers: ClassVar[list[str]] = []
    identifier_strategy: ClassVar[Literal["single", "composite", "hierarchical", "singleton"] | None] = "singleton"

    results: list[VrfCreate207StatusModel] | None = Field(
        default=None,
        description="List of statuses for each VRF creation request",
    )


class VrfListResponseModel(NDBaseModel):
    """
    Response body for listing VRFs.

    Based on: GET /fabrics/{fabricName}/vrfs response
    Schema: ``{ vrfs: vrfSchema[], meta: Metadata }``
    """

    identifiers: ClassVar[list[str]] = []
    identifier_strategy: ClassVar[Literal["single", "composite", "hierarchical", "singleton"] | None] = "singleton"

    vrfs: list[VrfDataModel] | None = Field(
        default=None,
        description="List of all VRFs under the given fabric",
    )
    meta: Metadata | None = Field(
        default=None,
        description="Pagination and result-count metadata",
    )


class VrfPreInformationResponseModel(NDBaseModel):
    """
    Response body for the VRF pre-information endpoint.

    Based on: components/schemas/vrfInfoGet
    Path: GET /fabrics/{fabricName}/vrfPreInformation
    """

    identifiers: ClassVar[list[str]] = []
    identifier_strategy: ClassVar[Literal["single", "composite", "hierarchical", "singleton"] | None] = "singleton"

    l3_vni: int | None = Field(
        default=None,
        alias="l3Vni",
        description="Layer 3 VNI (Virtual Network Identifier)",
    )
    vrf_name_prefix: str | None = Field(
        default=None,
        alias="vrfNamePrefix",
        description="Prefix for the VRF name",
    )
    vlan_id: int | None = Field(
        default=None,
        alias="vlanId",
        description="VLAN ID for the VRF",
    )
    default_security_group_tag: int | None = Field(
        default=None,
        alias="defaultSecurityGroupTag",
        description=("Tag ID for the default security group. Applicable only if " "security groups are enabled and enforced."),
    )


__all__ = [
    "ExternalVrfDataModel",
    "L4l7ServiceData",
    "Metadata",
    "MetadataCounts",
    "SecurityGroupData",
    "TrmData",
    "VrfCreate207StatusModel",
    "VrfCreateRequestModel",
    "VrfCreateResponseModel",
    "VrfDataModel",
    "VrfListResponseModel",
    "VrfPreInformationResponseModel",
    "VxlanCoreData",
    "VxlanFabricInstance",
]
