# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Ansible playbook configuration models.

These models represent the user-facing configuration schema used in Ansible
playbooks for normal switch addition, POAP, and RMA operations.

"""

from __future__ import annotations

import socket
from ipaddress import ip_address
from typing import Any, ClassVar, Literal

from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import (
    ConfigDict,
    Field,
    ValidationInfo,
    computed_field,
    field_validator,
    model_validator,
)
from ansible_collections.cisco.nd.plugins.module_utils.enums import PlatformType

from ansible_collections.cisco.nd.plugins.module_utils.config_actions.argument_spec import (
    config_actions_spec,
)
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.policies import (
    SWITCH_CONFIG_ACTIONS,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.models.nested import (
    NDNestedModel,
)

from ansible_collections.cisco.nd.plugins.module_utils.models.manage_switches.enums import (
    SnmpV3AuthProtocol,
    SwitchRole,
)
from ansible_collections.cisco.nd.plugins.module_utils.common.validators import (
    require_hostname,
    validate_cidr,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_switches.validators import (
    check_discovery_credentials_pair,
    require_serial_number,
)


class ConfigDataModel(NDNestedModel):
    """
    Hardware and gateway network data required for POAP and RMA operations.

    Maps to config.preprovision.config_data in the playbook.
    """

    identifiers: ClassVar[list[str]] = []

    models: list[str] = Field(
        alias="models",
        min_length=1,
        description="List of model of modules in switch to Bootstrap/Pre-provision/RMA",
    )
    gateway: str = Field(description="Gateway IP with mask for the switch (e.g., 192.168.0.1/24)")
    breakout: str | None = Field(
        default=None,
        min_length=1,
        description="NX-OS interface breakout commands to apply during bootstrap",
    )

    @field_validator("models", mode="before")
    @classmethod
    def validate_models_list(cls, v: Any) -> list[str]:
        """
        # Summary

        Validate that POAP/pre-provision config data includes a non-empty
        module model list.

        ## Raises

        - `ValueError`: Raised when ``models`` is missing, not a list, or empty.
        """
        if v is None:
            raise ValueError("'models' is required in config_data. Provide a list of module model strings, e.g. models: [N9K-X9364v, N9K-vSUP]")
        if not isinstance(v, list):
            raise ValueError(f"'models' must be a list of module model strings, got: {type(v).__name__}. e.g. models: [N9K-X9364v, N9K-vSUP]")
        if len(v) == 0:
            raise ValueError("'models' list cannot be empty. Provide at least one module model string, e.g. models: [N9K-X9364v, N9K-vSUP]")
        return v

    @field_validator("gateway", mode="before")
    @classmethod
    def validate_gateway(cls, v: str) -> str:
        """
        # Summary

        Validate the config-data gateway as a non-empty CIDR value.

        ## Raises

        - `ValueError`: Raised when the gateway is empty or cannot be parsed as
            CIDR.
        """
        if not v or not v.strip():
            raise ValueError("gateway cannot be empty")
        return validate_cidr(v)


class POAPConfigModel(NDNestedModel):
    """Bootstrap POAP config for a single switch.

    Used when ``poap`` is specified alone (bootstrap-only operation).
    ``serial_number`` and ``hostname`` are mandatory; all other fields are optional.
    Model, version, and config data are sourced from the bootstrap API at runtime.
    ``software_image`` can be provided to select the software image used during POAP import.
    The authored hostname and role take precedence over device-reported values.
    The bootstrap API supplies the role only when it is omitted from the config.
    """

    identifiers: ClassVar[list[str]] = []

    # Mandatory
    serial_number: str = Field(
        alias="serialNumber",
        min_length=1,
        description="Serial number of the physical switch to Bootstrap",
    )
    hostname: str = Field(description="Hostname for the switch during bootstrap")

    # Optional
    discovery_username: str | None = Field(
        default=None,
        alias="discoveryUsername",
        description="Username for device discovery during POAP",
    )
    discovery_password: str | None = Field(
        default=None,
        alias="discoveryPassword",
        description="Password for device discovery during POAP",
    )
    software_image: str | None = Field(
        default=None,
        alias="softwareImage",
        min_length=1,
        description="Software image file to use during POAP import",
    )

    @field_validator("hostname", mode="before")
    @classmethod
    def validate_hostname_field(cls, v: str) -> str:
        """Validate hostname is not empty and well-formed."""
        return require_hostname(v)

    @model_validator(mode="after")
    def validate_discovery_credentials_pair(self) -> "POAPConfigModel":
        """Validate that discovery_username and discovery_password are both set or both absent."""
        check_discovery_credentials_pair(self.discovery_username, self.discovery_password)
        return self

    @field_validator("serial_number", mode="before")
    @classmethod
    def validate_serial_number_field(cls, v: str) -> str:
        """Validate serial_number is not empty."""
        return require_serial_number(v)


class PreprovisionConfigModel(NDNestedModel):
    """Pre-provision config for a single switch.

    Used when ``preprovision`` is specified alone.
    All five fields — ``serial_number``, ``model``, ``version``, ``hostname``,
    and ``config_data`` — are mandatory because the controller has no physical
    switch to pull these values from.
    """

    identifiers: ClassVar[list[str]] = []
    model_config = ConfigDict(extra="forbid")

    # Mandatory
    serial_number: str = Field(
        alias="serialNumber",
        min_length=1,
        description="Serial number of switch to Pre-provision",
    )
    model: str = Field(min_length=1, description="Model of switch to Pre-provision")
    version: str = Field(min_length=1, description="Software version of switch to Pre-provision")
    hostname: str = Field(description="Hostname for the switch during pre-provision")
    config_data: ConfigDataModel = Field(
        alias="configData",
        description=("Basic config data of switch to Pre-provision. " "'models' (list of module models) and 'gateway' (IP with mask) are mandatory."),
    )

    # Optional
    discovery_username: str | None = Field(
        default=None,
        alias="discoveryUsername",
        description="Username for device discovery during pre-provision",
    )
    discovery_password: str | None = Field(
        default=None,
        alias="discoveryPassword",
        description="Password for device discovery during pre-provision",
    )

    @field_validator("hostname", mode="before")
    @classmethod
    def validate_hostname_field(cls, v: str) -> str:
        """Validate hostname is not empty and well-formed."""
        return require_hostname(v)

    @model_validator(mode="after")
    def validate_discovery_credentials_pair(self) -> "PreprovisionConfigModel":
        """Validate that discovery_username and discovery_password are both set or both absent."""
        check_discovery_credentials_pair(self.discovery_username, self.discovery_password)
        return self

    @field_validator("serial_number", mode="before")
    @classmethod
    def validate_serial_number_field(cls, v: str) -> str:
        """Validate serial_number is not empty."""
        return require_serial_number(v)


class RMAConfigModel(NDNestedModel):
    """
    RMA configuration entry for replacing a single switch via bootstrap.

    The old switch is identified from the fabric inventory using ``seed_ip``.
    All switch properties (model, version, gateway, modules) are sourced from
    the bootstrap API at runtime — only the new serial number is required.

    The switch being replaced must be in maintenance mode and either shut down
    or disconnected from the network before initiating the RMA operation.
    """

    identifiers: ClassVar[list[str]] = []

    # Required
    new_serial_number: str = Field(
        alias="newSerialNumber",
        min_length=1,
        description="Serial number of the replacement switch to bootstrap for RMA",
    )

    # Optional
    discovery_username: str | None = Field(
        default=None,
        alias="discoveryUsername",
        description="Username for device discovery during RMA bootstrap",
    )
    discovery_password: str | None = Field(
        default=None,
        alias="discoveryPassword",
        description="Password for device discovery during RMA bootstrap",
    )

    @field_validator("new_serial_number", mode="before")
    @classmethod
    def validate_serial_numbers(cls, v: str) -> str:
        """Validate new_serial_number is not empty."""
        return require_serial_number(v, "new_serial_number")

    @model_validator(mode="after")
    def validate_discovery_credentials_pair(self) -> "RMAConfigModel":
        """Validate that discovery_username and discovery_password are both set or both absent."""
        check_discovery_credentials_pair(self.discovery_username, self.discovery_password)
        return self


class SwitchConfigModel(NDBaseModel):
    """
    Per-switch configuration entry in the Ansible playbook config list.

    Supports normal switch addition, POAP (Bootstrap), Pre-provision, Swap
    (both poap+preprovision), and RMA operations. The operation type is derived
    from the presence of poap, preprovision, and/or rma fields.
    """

    identifiers: ClassVar[list[str]] = ["seed_ip"]
    identifier_strategy: ClassVar[Literal["single", "composite", "hierarchical", "singleton"] | None] = "single"

    # Fields excluded from diff — only seed_ip + role are compared
    exclude_from_diff: ClassVar[list[str]] = [
        "username",
        "password",
        "use_credential_for_write",
        "auth_proto",
        "preserve_config",
        "platform_type",
        "poap",
        "preprovision",
        "rma",
        "operation_type",
    ]

    # Required fields
    seed_ip: str = Field(
        alias="seedIp",
        min_length=1,
        description="Seed IP address or DNS name of the switch",
    )

    # Optional fields — required for merged/overridden, optional for query/deleted
    username: str | None = Field(
        default=None,
        alias="userName",
        description="Login username to the switch (required for merged/overridden states)",
    )
    password: str | None = Field(
        default=None,
        description="Login password to the switch (required for merged/overridden states)",
    )
    use_credential_for_write: bool = Field(
        default=False,
        alias="useCredentialForWrite",
        description=("Set ND useCredentialForWrite for supported onboarding requests; " "the credential source depends on the selected operation path."),
    )
    # Optional fields with defaults
    auth_proto: SnmpV3AuthProtocol = Field(
        default=SnmpV3AuthProtocol.MD5,
        alias="authProto",
        description="Authentication protocol to use",
    )
    role: SwitchRole | None = Field(
        default=None,
        description="Role to assign to the switch. Omit to use the controller default.",
    )
    preserve_config: bool | None = Field(
        default=None,
        alias="preserveConfig",
        description="Set to false for greenfield or true for brownfield deployment; the omitted default is derived from the fabric type.",
    )
    platform_type: PlatformType | None = Field(
        default=None,
        alias="platformType",
        description="Platform type of the switch (nx-os, ios-xe, etc.). Omit to use nx-os for add operations.",
    )

    # POAP, Pre-provision and RMA configurations
    poap: POAPConfigModel | None = Field(
        default=None,
        description="Bootstrap POAP config (serial_number + hostname mandatory)",
    )
    preprovision: PreprovisionConfigModel | None = Field(
        default=None,
        description="Pre-provision config (serial_number, model, version, hostname, config_data all mandatory)",
    )
    rma: list[RMAConfigModel] | None = Field(
        default=None,
        description="RMA (Return Material Authorization) configurations for switch replacement",
    )

    # Computed fields

    @computed_field
    @property
    def operation_type(
        self,
    ) -> Literal["normal", "poap", "preprovision", "swap", "rma"]:
        """Determine the operation type from this config.

        ## Returns

            ``'swap'`` if both poap and preprovision are present,
            ``'poap'`` if only bootstrap poap is present,
            ``'preprovision'`` if only preprovision is present,
            ``'rma'`` if RMA configs are present,
            ``'normal'`` otherwise.
        -"""
        if self.poap and self.preprovision:
            return "swap"
        if self.poap:
            return "poap"
        if self.preprovision:
            return "preprovision"
        if self.rma:
            return "rma"
        return "normal"

    def to_config_dict(self) -> dict[str, Any]:
        """Return the playbook config as a dict with all credentials stripped.

        ## Returns

        - Dict of config fields with ``username``, ``password``,
            ``discovery_username``, and ``discovery_password`` excluded.
        """
        return self.to_config(
            exclude={
                "username": True,
                "password": True,
                "poap": {"discovery_username": True, "discovery_password": True},
                "preprovision": {
                    "discovery_username": True,
                    "discovery_password": True,
                },
                "rma": {"__all__": {"discovery_username": True, "discovery_password": True}},
            }
        )

    @model_validator(mode="after")
    def reject_auth_proto_for_special_ops(self) -> "SwitchConfigModel":
        """
        # Summary

        Reject non-MD5 ``auth_proto`` when POAP, Pre-provision, Swap, or RMA is
        configured.

        These operations always use MD5 internally. By validating mode='after',
        all inputs have already been coerced by Pydantic into a typed
        SnmpV3AuthProtocol value, so a direct enum comparison is safe.

        ## Raises

        - `ValueError`: Raised when a special operation provides an authentication
            protocol other than MD5.
        """
        if (self.poap or self.preprovision or self.rma) and self.auth_proto != SnmpV3AuthProtocol.MD5:
            if self.poap or self.preprovision:
                op = "POAP/Pre-provision"
            else:
                op = "RMA"
            raise ValueError(
                f"'auth_proto' must not be specified for {op} operations. "
                f"The authentication protocol is always MD5 and is set "
                f"automatically. Received: '{self.auth_proto.value}'"
            )
        return self

    @model_validator(mode="after")
    def validate_special_ops_exclusion(self) -> "SwitchConfigModel":
        """
        # Summary

        Validate mutually exclusive operation combinations.

        Allowed:
          - poap only (Bootstrap)
          - preprovision only (Pre-provision)
          - poap + preprovision (Swap)
          - rma (RMA)
        Not allowed:
          - rma combined with poap or preprovision

        ## Raises

        - `ValueError`: Raised when RMA is combined with POAP or pre-provision data
            for the same switch.
        - `ValueError`: Raised when write-credential selection is enabled for a
            serial-swap operation.
        """
        if self.rma and (self.poap or self.preprovision):
            raise ValueError("Cannot specify 'rma' together with 'poap' or 'preprovision' for the same switch")
        if self.poap and self.preprovision and self.use_credential_for_write:
            raise ValueError("'use_credential_for_write: true' is not supported for serial-swap operations")
        if self.poap and self.preprovision and self.poap.serial_number == self.preprovision.serial_number:
            raise ValueError("A serial swap requires different physical and pre-provision serial numbers")
        return self

    @model_validator(mode="after")
    def validate_special_ops_credentials(self) -> "SwitchConfigModel":
        """
        # Summary

        Validate credentials for POAP, Pre-provision, Swap, and RMA operations.

        ## Raises

        - `ValueError`: Raised when special operations are missing username/password
            or use a username other than ``admin``.
        """
        if self.poap or self.preprovision or self.rma:
            if not self.username or not self.password:
                raise ValueError("For POAP, Pre-provision, and RMA operations, username and password are required")
            if self.username != "admin":
                raise ValueError("For POAP, Pre-provision, and RMA operations, username should be 'admin'")
        return self

    @model_validator(mode="after")
    def apply_state_defaults(self, info: ValidationInfo) -> "SwitchConfigModel":
        """
        # Summary

        Apply state-aware defaults and enforcement using validation context.

        When ``context={"state": "merged"}`` (or ``"overridden"``) is passed
        to ``model_validate()``, the model:
        - Preserves omitted ``role`` so the controller can apply its default.
        - Rejects explicit ``role=None``; omit the field instead.
        - Enforces that ``username`` and ``password`` are provided.

        For ``query`` / ``deleted`` (or no context), fields remain as-is.

        ## Raises

        - `ValueError`: Raised when RMA is used outside merged state, ``role`` is
            explicitly set to null, or write states omit required credentials.
        """
        state = (info.context or {}).get("state") if info else None

        # RMA only allowed with merged
        if self.rma and state not in (None, "merged"):
            raise ValueError(f"RMA operations require 'merged' state, " f"got '{state}' (switch: {self.seed_ip})")

        if "role" in self.model_fields_set and self.role is None:
            raise ValueError(f"role cannot be null; omit role to use the controller default (switch: {self.seed_ip})")

        if state in ("merged", "overridden", "replaced"):
            if not self.username or not self.password:
                raise ValueError(f"username and password are required " f"for '{state}' state " f"(switch: {self.seed_ip})")
        return self

    @field_validator("seed_ip", mode="before")
    @classmethod
    def validate_seed_ip(cls, v: str) -> str:
        """
        # Summary

        Resolve ``seed_ip`` to an IP address.

        Accepts IPv4, IPv6, or a DNS name / hostname.  When the input
        is not a valid IP address a DNS lookup is performed and the
        resolved IPv4 address is returned so that downstream code
        always works with a clean IP.

        ## Raises

        - `ValueError`: Raised when ``seed_ip`` is empty, not an IP address, and
            cannot be resolved through DNS.
        """
        if not v or not v.strip():
            raise ValueError("seed_ip cannot be empty")

        v = v.strip()

        # Fast path: already a valid IP address
        try:
            ip_address(v)
            return v
        except ValueError:
            pass

        # Not an IP — attempt DNS resolution (IPv4 first, then IPv6)
        for family in (socket.AF_INET, socket.AF_INET6):
            try:
                addr_info = socket.getaddrinfo(v, None, family)
                if addr_info:
                    return addr_info[0][4][0]
            except socket.gaierror:
                continue

        raise ValueError(f"'{v}' is not a valid IP address and could not be resolved via DNS")

    @field_validator("rma", mode="before")
    @classmethod
    def validate_rma_list_not_empty(cls, v: list | None) -> list | None:
        """
        # Summary

        Validate that if an RMA list is provided, it is not empty.

        ## Raises

        - `ValueError`: Raised when ``rma`` is provided as an empty list.
        """
        if v is not None and len(v) == 0:
            raise ValueError("RMA list cannot be empty if provided")
        return v

    @field_validator("auth_proto", mode="before")
    @classmethod
    def normalize_auth_proto(cls, v: str | SnmpV3AuthProtocol | None) -> SnmpV3AuthProtocol:
        """
        # Summary

        Normalize ``auth_proto`` to handle case-insensitive input.

        ## Raises

        - `ValueError`: Raised when the supplied authentication protocol is not
            supported.
        """
        return SnmpV3AuthProtocol.normalize(v)

    @field_validator("role", mode="before")
    @classmethod
    def normalize_role(cls, v: str | SwitchRole | None) -> SwitchRole | None:
        """
        # Summary

        Normalize ``role`` for case-insensitive and underscore-to-camelCase
        matching. Returns ``None`` for an omitted value; explicit null is
        rejected by the model validator.

        ## Raises

        - `ValueError`: Raised when the supplied role is not supported.
        """
        if v is None:
            return None
        return SwitchRole.normalize(v)

    @field_validator("platform_type", mode="before")
    @classmethod
    def normalize_platform_type(cls, v: str | PlatformType | None) -> PlatformType | None:
        """
        # Summary

        Normalize switch config ``platform_type`` values for case-insensitive
        matching and reject platform families that are not supported for switch
        add operations.

        ## Raises

        - `ValueError`: Raised when ``platform_type`` is invalid, or when it is a
            valid read-side platform value that this module does not support
            for switch add payloads, such as ``sonic`` or ``apic``.
        """
        platform_type = cls._normalize_config_platform_type(v)
        if platform_type in (PlatformType.SONIC, PlatformType.APIC):
            raise ValueError(f"platform_type '{platform_type.value}' is not supported. " "Supported platform_type values: nx-os, ios-xe, ios-xr, other.")
        return platform_type

    @staticmethod
    def _normalize_config_platform_type(value: str | PlatformType | None) -> PlatformType | None:
        """
        # Summary

        Normalize user-facing ``platform_type`` input for switch config models.

        ## Raises

        - `ValueError`: Raised when the supplied value is not a known
            ``PlatformType``.
        """
        if value is None:
            return None
        if isinstance(value, PlatformType):
            return value
        if isinstance(value, str):
            normalized = value.lower().replace("_", "-")
            for platform_type in PlatformType:
                if platform_type.value == normalized:
                    return platform_type
        raise ValueError(f"Invalid platform_type: {value}. Valid options: {PlatformType.choices()}")

    def to_payload(self) -> dict[str, Any]:
        """Convert to API payload format."""
        return self.model_dump(
            by_alias=True,
            exclude_none=True,
        )

    @classmethod
    def from_switch_data(cls, sw: Any) -> "SwitchConfigModel":
        """
        # Summary

        Build a config-shaped entry from a live inventory record.

        Only the fields recoverable from the ND inventory API are populated.
        Credentials (username, password) are intentionally omitted.

        ## Parameters

        - `sw`: A SwitchDataModel instance from the fabric inventory.

        ## Returns

        - SwitchConfigModel instance with seed_ip, role, and platform_type
            populated from live data.

        ## Raises

        - `ValueError`: If the inventory record is missing a management IP,
                making it impossible to construct a valid config entry.
        """
        if not sw.fabric_management_ip:
            raise ValueError(f"Switch {sw.switch_id!r} has no fabric_management_ip — cannot build a gathered config entry without a seed IP.")

        platform_type = sw.additional_data.platform_type if sw.additional_data and hasattr(sw.additional_data, "platform_type") else None

        data: dict[str, Any] = {"seed_ip": sw.fabric_management_ip}
        if sw.switch_role is not None:
            data["role"] = sw.switch_role
        if platform_type is not None:
            data["platform_type"] = platform_type

        return cls.model_validate(data)

    def to_gathered_dict(self) -> dict[str, Any]:
        """Return a config dict suitable for gathered output.

        platform_type is included when present so gathered non-NX switches can be
        replayed without changing their platform identity.
        username and password are replaced with placeholders so the returned
        data is immediately usable as ``config:`` input after substituting
        real credentials.

        ## Returns

        - Dict with seed_ip, role, auth_proto, platform_type,
            username set to ``"<username>"``, password set to ``"<password>"``.
        """
        result = self.to_config()
        for key in ("poap", "preprovision", "rma", "operation_type"):
            result.pop(key, None)
        result["username"] = "<username>"
        result["password"] = "<password>"
        return result

    @classmethod
    def get_argument_spec(cls) -> dict[str, Any]:
        """Return the Ansible argument spec for nd_manage_switches."""
        spec = dict(
            fabric=dict(type="str", required=True),
            bootstrap_wait=dict(
                type="dict",
                default={},
                options=dict(
                    timeout=dict(type="int", default=300),
                    interval=dict(type="int", default=5),
                ),
            ),
            state=dict(
                type="str",
                default="merged",
                choices=["merged", "replaced", "overridden", "deleted", "gathered"],
            ),
            config=dict(
                type="list",
                elements="dict",
                options=dict(
                    seed_ip=dict(type="str", required=True),
                    username=dict(type="str"),
                    password=dict(type="str", no_log=True),
                    use_credential_for_write=dict(type="bool", default=False),
                    auth_proto=dict(
                        type="str",
                        default="MD5",
                        choices=[
                            "MD5",
                            "SHA",
                            "MD5_DES",
                            "MD5_AES",
                            "SHA_DES",
                            "SHA_AES",
                            "SHA_AES_256",
                            "SHA_224",
                            "SHA_224_AES",
                            "SHA_224_AES_256",
                            "SHA_256",
                            "SHA_256_AES",
                            "SHA_256_AES_256",
                            "SHA_384",
                            "SHA_384_AES",
                            "SHA_384_AES_256",
                            "SHA_512",
                            "SHA_512_AES",
                            "SHA_512_AES_256",
                        ],
                    ),
                    role=dict(
                        type="str",
                        choices=[
                            "leaf",
                            "spine",
                            "border",
                            "border_spine",
                            "border_gateway",
                            "border_gateway_spine",
                            "super_spine",
                            "border_super_spine",
                            "border_gateway_super_spine",
                            "access",
                            "aggregation",
                            "edge_router",
                            "core_router",
                            "tor",
                        ],
                    ),
                    preserve_config=dict(type="bool"),
                    platform_type=dict(
                        type="str",
                        choices=[
                            "nx-os",
                            "ios-xe",
                            "ios-xr",
                            "other",
                        ],
                    ),
                    poap=dict(
                        type="dict",
                        options=dict(
                            serial_number=dict(type="str", required=True),
                            hostname=dict(type="str", required=True),
                            discovery_username=dict(type="str"),
                            discovery_password=dict(type="str", no_log=True),
                            software_image=dict(type="str"),
                        ),
                    ),
                    preprovision=dict(
                        type="dict",
                        options=dict(
                            serial_number=dict(type="str", required=True),
                            model=dict(type="str", required=True),
                            version=dict(type="str", required=True),
                            hostname=dict(type="str", required=True),
                            discovery_username=dict(type="str"),
                            discovery_password=dict(type="str", no_log=True),
                            config_data=dict(
                                type="dict",
                                required=True,
                                options=dict(
                                    models=dict(
                                        type="list",
                                        elements="str",
                                        required=True,
                                    ),
                                    gateway=dict(type="str", required=True),
                                    breakout=dict(type="str"),
                                ),
                            ),
                        ),
                    ),
                    rma=dict(
                        type="list",
                        elements="dict",
                        options=dict(
                            new_serial_number=dict(type="str", required=True),
                            discovery_username=dict(type="str"),
                            discovery_password=dict(type="str", no_log=True),
                        ),
                    ),
                ),
            ),
        )
        spec.update(config_actions_spec(SWITCH_CONFIG_ACTIONS))
        return spec
