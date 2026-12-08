# Copyright: (c) 2026, Cisco and/or its affiliates.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Authored external streaming options for the ND 4.2.1 and 4.3.1 request contracts."""

from __future__ import annotations

import re
from datetime import date
from email.errors import HeaderParseError
from email.headerregistry import Address
from typing import Annotated, Literal

from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import AfterValidator, BaseModel, ConfigDict, Field

_RFC3339 = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt](?:[01][0-9]|2[0-3]):[0-5][0-9]:" r"(?:[0-5][0-9]|60)(?:\.[0-9]+)?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


def _validate_email(value: str) -> str:
    """Validate a mailbox address without normalizing it for the request."""
    try:
        mailbox = Address(addr_spec=value)
    except (ValueError, HeaderParseError):
        raise ValueError("Expected an email address") from None
    if not mailbox.username or not mailbox.domain:
        raise ValueError("Expected an email address")
    return value


def _validate_date_time(value: str) -> str:
    """Require an RFC 3339 timestamp with a timezone and valid calendar date."""
    if _RFC3339.fullmatch(value) is None:
        raise ValueError("Expected an RFC 3339 date-time")
    try:
        date.fromisoformat(value[:10])
    except ValueError:
        raise ValueError("Expected an RFC 3339 date-time") from None
    return value


_EmailAddress = Annotated[str, AfterValidator(_validate_email), Field(json_schema_extra={"format": "email"})]
_DateTime = Annotated[str, AfterValidator(_validate_date_time), Field(json_schema_extra={"format": "date-time"})]
_Severities = list[Literal["critical", "major", "minor", "warning"]]
_RiskReports = list[Literal["software", "hardware"]]


class _StreamingInput(BaseModel):
    """Validate declared authored keys while allowing schema extensions."""

    model_config = ConfigDict(strict=True, extra="allow", hide_input_in_errors=True)


class _AdvancedAnomalies(_StreamingInput):
    active_bugs: _Severities = Field(default=None, alias="activeBugs")
    capacity: _Severities = Field(default=None)
    compliance: _Severities = Field(default=None)
    configuration: _Severities = Field(default=None)
    connectivity: _Severities = Field(default=None)
    gpu: _Severities = Field(default=None)
    hardware: _Severities = Field(default=None)
    integrations: _Severities = Field(default=None)
    statistics: _Severities = Field(default=None)
    system: _Severities = Field(default=None)
    system_configuration: _Severities = Field(default=None, alias="systemConfiguration")
    telemetry: _Severities = Field(default=None)
    telemetry_configuration: _Severities = Field(default=None, alias="telemetryConfiguration")


class _AdvancedAdvisories(_StreamingInput):
    best_practices: _Severities = Field(default=None, alias="bestPractices")
    field_notice: _Severities = Field(default=None, alias="fieldNotice")
    hardware_end_of_life: _Severities = Field(default=None, alias="hardwareEndOfLife")
    security: _Severities = Field(default=None)
    software_end_of_life: _Severities = Field(default=None, alias="softwareEndOfLife")


class _SyslogSelection(_StreamingInput):
    anomalies: _Severities = Field(default=None)


class _WebhookSelection(_SyslogSelection):
    advisories: _Severities = Field(default=None)


class _BasicEventSelection(_WebhookSelection):
    collection_type: Literal["basic"] = Field(alias="collectionType")


class _AdvancedEventSelection(_StreamingInput):
    collection_type: Literal["advanced"] = Field(alias="collectionType")
    anomalies: _AdvancedAnomalies = Field(default=None)
    advisories: _AdvancedAdvisories = Field(default=None)


class _BasicEmailSelection(_BasicEventSelection):
    risk_and_conformance_reports: _RiskReports = Field(default=None, alias="riskAndConformanceReports")


class _AdvancedEmailSelection(_AdvancedEventSelection):
    risk_and_conformance_reports: _RiskReports = Field(default=None, alias="riskAndConformanceReports")


class _EmailInput(_StreamingInput):
    name: str = Field(default=None)
    receiver_email: list[_EmailAddress] = Field(default=None, alias="receiverEmail")
    format: Literal["html", "text"] = Field(default=None)
    start_date: _DateTime = Field(default=None, alias="startDate")
    collection_frequency_in_days: int = Field(default=None, alias="collectionFrequencyInDays")
    collection_settings: _BasicEmailSelection | _AdvancedEmailSelection = Field(default=None, alias="collectionSettings", discriminator="collection_type")
    only_include_active_alerts: bool = Field(default=None, alias="onlyIncludeActiveAlerts")


class _MessageBusEventOptions(_StreamingInput):
    statistics: list[Literal["interfaces", "protocol", "resources", "environmental", "endpoints"]] = Field(default=None)
    faults: list[Literal["critical", "major", "minor", "warning", "info"]] = Field(default=None)
    audit_logs: list[Literal["creation", "deletion", "modification"]] = Field(default=None, alias="auditLogs")


class _BasicMessageBusSelection(_BasicEventSelection, _MessageBusEventOptions):
    """Message bus selection using a single list per event type."""


class _AdvancedMessageBusSelection(_AdvancedEventSelection, _MessageBusEventOptions):
    """Message bus selection using lists grouped by event category."""


class _MessageBusInput(_StreamingInput):
    server: str = Field(default=None)
    collection_type: Literal["alertsAndEvents", "usage"] = Field(default=None, alias="collectionType")
    collection_settings: _BasicMessageBusSelection | _AdvancedMessageBusSelection = Field(
        default=None, alias="collectionSettings", discriminator="collection_type"
    )


class _SyslogInput(_StreamingInput):
    servers: list[str] = Field(default=None)
    facility: str = Field(default=None)
    collection_settings: _SyslogSelection = Field(default=None, alias="collectionSettings")


class _WebhookInput(_StreamingInput):
    destination: str = Field(default=None)
    collection_settings: _WebhookSelection = Field(default=None, alias="collectionSettings")


class ExternalStreamingInputModel(_StreamingInput):
    """Validate authored profiles while allowing storage and replay as wire dictionaries."""

    model_config = ConfigDict(populate_by_name=True)

    email: list[_EmailInput] = Field(default=None)
    message_bus: list[_MessageBusInput] = Field(default=None, alias="messageBus")
    syslog: _SyslogInput = Field(default=None)
    webhooks: list[_WebhookInput] = Field(default=None)
