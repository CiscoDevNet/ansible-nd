# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Unit tests for manage_switches/nd_switch_resources.py."""

# pylint: disable=missing-function-docstring,protected-access,too-few-public-methods,too-many-lines,too-many-arguments
# pylint: disable=use-implicit-booleaness-not-comparison,unnecessary-lambda,cell-var-from-loop

from __future__ import annotations

import logging
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import ValidationError
from ansible_collections.cisco.nd.plugins.module_utils.config_actions.types import ConfigActions
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum, OperationType
from ansible_collections.cisco.nd.plugins.module_utils.manage_switches.utils import (
    PayloadUtils,
    SwitchFabricUtils,
    SwitchWaitUtils,
    SwitchOperationError,
    build_bootstrap_index,
    build_poap_data_block,
    determine_operation_type,
    get_switch_field,
    group_switches_by_credentials,
    group_switches_by_add_credentials,
    mask_password,
    query_bootstrap_switches,
)
from ansible_collections.cisco.nd.plugins.module_utils.manage_switches.nd_switch_resources import (
    AddPhaseSpec,
    ApiCallSpec,
    BootstrapCache,
    BulkAddSpec,
    DiscoveryBatchSpec,
    NDSwitchResourceModule,
    POAPHandler,
    PostAddProcessingSpec,
    RMAHandler,
    SwitchDiffEngine,
    SwitchDiscoveryService,
    SwitchFabricOps,
    SwitchPlan,
    SwitchServiceContext,
    _request_with_retry_policy,
)
from ansible_collections.cisco.nd.plugins.module_utils.manage_switches.fabric_switch_capabilities import (
    AI_VXLAN_IBGP_BROWNFIELD_ROLES,
    CAPABILITY_BY_FABRIC_TYPE,
    CAMPUS_VXLAN_IOS_XE_ROLES,
    CAMPUS_VXLAN_NX_OS_ROLES,
    CAMPUS_VXLAN_ROLES,
    DATA_CENTER_VXLAN_IBGP_BROWNFIELD_ROLES,
    DATA_CENTER_VXLAN_IBGP_GREENFIELD_ROLES,
    SUPER_SPINE_ROLES,
    SUPPORTED_SWITCH_ONBOARDING_FABRIC_TYPES,
    SwitchFabricCapabilityError,
    validate_switch_configs_for_fabric_type,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import NDConfigCollection
from ansible_collections.cisco.nd.plugins.module_utils.nd_output import NDOutput
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_switches.config_models import SwitchConfigModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_switches.enums import SwitchRole
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_switches.switch_data_models import SwitchDataModel
from ansible_collections.cisco.nd.plugins.module_utils.rest.results import Results


class FailJsonError(RuntimeError):
    """Raised by fake module.fail_json."""


class FakeModule:
    """Small AnsibleModule stand-in for resource tests."""

    check_mode = False

    def __init__(self):
        self.params = {}
        self.exit_kwargs = None
        self.fail_kwargs = None

    def fail_json(self, **kwargs):
        self.fail_kwargs = kwargs
        raise FailJsonError(kwargs.get("msg", "fail_json called"))

    def exit_json(self, **kwargs):
        self.exit_kwargs = kwargs


class FakeRestSend:
    """RestSend stand-in with mutable retry settings and current result state."""

    def __init__(self):
        self.timeout = 300
        self.send_interval = 5
        self.response_current = {}
        self.result_current = {}
        self.controller_version = "4.2.1.10"
        self.path = None
        self.verb = None
        self.return_code = 200
        self.success = True
        self.error_summary = ""
        self.commit_handler = None

    def commit(self):
        """Execute a FabricContext request through the owning FakeND."""
        if self.commit_handler is None:
            raise AssertionError("FakeRestSend commit handler is not configured")
        self.commit_handler(path=self.path, verb=self.verb, data=None)
        self.return_code = self.response_current.get("RETURN_CODE", 200)
        self.success = self.result_current.get("success", True)


class FakeND:
    """NDModule stand-in that records calls and publishes rest_send state."""

    def __init__(self, data=None, response_current=None, result_current=None, exc=None):
        self.module = FakeModule()
        self.rest_send = FakeRestSend()
        self._data = data if data is not None else {}
        self._response_current = response_current or {"DATA": self._data, "MESSAGE": "OK", "RETURN_CODE": 200}
        self._result_current = result_current or {"success": True, "changed": True}
        self._exc = exc
        self.calls = []
        self.rest_send.commit_handler = self.request

    def _get_rest_send(self):
        return self.rest_send

    def get_rest_send(self):
        return self.rest_send

    def request(self, path=None, *, verb, data=None):
        self.calls.append(
            {
                "path": path,
                "verb": verb,
                "data": data,
                "timeout": self.rest_send.timeout,
                "send_interval": self.rest_send.send_interval,
            }
        )
        if self._exc:
            raise self._exc
        self.rest_send.response_current = self._response_current
        self.rest_send.result_current = self._result_current
        return self._data


class ListLogger:
    """Logger stand-in that records messages without requiring logging setup."""

    def __init__(self):
        self.messages = []

    def debug(self, *args, **kwargs):  # pylint: disable=unused-argument
        self.messages.append(("debug", args))

    def info(self, *args, **kwargs):  # pylint: disable=unused-argument
        self.messages.append(("info", args))

    def warning(self, *args, **kwargs):  # pylint: disable=unused-argument
        self.messages.append(("warning", args))

    def error(self, *args, **kwargs):  # pylint: disable=unused-argument
        self.messages.append(("error", args))


def _cfg(seed_ip="192.0.2.10", role="leaf", state="merged", **overrides):
    data = {"seed_ip": seed_ip, "username": "admin", "password": "password", "role": role}
    data.update(overrides)
    return SwitchConfigModel.model_validate(data, context={"state": state})


def _cfg_without_role(seed_ip="192.0.2.10", state="merged", **overrides):
    data = {"seed_ip": seed_ip, "username": "admin", "password": "password"}
    data.update(overrides)
    return SwitchConfigModel.model_validate(data, context={"state": state})


def _sw(seed_ip, switch_id, role="leaf", discovery_status="ok", system_mode="normal", **overrides):
    data = {
        "switchId": switch_id,
        "serialNumber": switch_id,
        "fabricManagementIp": seed_ip,
        "hostname": f"{switch_id.lower()}-host",
        "model": "N9K-C93180YC-EX",
        "softwareVersion": "10.3(1)",
        "switchRole": role,
        "additionalData": {
            "discoveryStatus": discovery_status,
            "systemMode": system_mode,
            "platformType": "nx-os",
        },
    }
    data.update(overrides)
    return SwitchDataModel.from_response(data)


def _ctx(nd=None, results=None, log=None):
    return SwitchServiceContext(
        nd=nd or FakeND(),
        results=results or Results(),
        fabric="FAB1",
        log=log or ListLogger(),
        save_config=False,
        deploy_config=False,
    )


def _empty_plan(**overrides):
    data = {
        "to_add": [],
        "to_update": [],
        "to_delete": [],
        "migration_mode": [],
        "idempotent": [],
        "to_bootstrap": [],
        "normal_readd": [],
        "to_preprovision": [],
        "to_swap": [],
        "to_rma": [],
        "to_delete_existing": [],
    }
    data.update(overrides)
    return SwitchPlan(**data)


class RecordingWait:
    """Wait utility stand-in that records waits and can fail."""

    def __init__(self, manageable=True, rma_ready=True):
        self.manageable = manageable
        self.rma_ready = rma_ready
        self.manageable_calls = []
        self.rma_calls = []
        self.post_add_calls = []

    def wait_for_switch_manageable(self, serial_numbers, **kwargs):
        self.manageable_calls.append((list(serial_numbers), kwargs))
        return self.manageable

    def wait_for_rma_switch_ready(self, serial_numbers):
        self.rma_calls.append(list(serial_numbers))
        return self.rma_ready

    def wait_for_post_add_switches(self, **kwargs):
        self.post_add_calls.append(kwargs)
        return self.manageable


class RecordingFabricOps:
    """Fabric operation stand-in that records handler orchestration."""

    def __init__(self, fail_finalize=False):
        self.fail_finalize = fail_finalize
        self.post_add_calls = []
        self.saved_credentials = []
        self.role_updates = []
        self.finalized = []
        self.deleted = []
        self.bulk_adds = []

    def post_add_processing(self, spec):
        self.post_add_calls.append(spec)

    def bulk_save_credentials(self, switch_actions):
        self.saved_credentials.append(list(switch_actions))

    def bulk_update_roles(self, switch_actions):
        self.role_updates.append(list(switch_actions))

    def finalize(self, serial_numbers=None):
        if self.fail_finalize:
            raise SwitchOperationError("finalize failed")
        self.finalized.append(list(serial_numbers or []))

    def bulk_delete(self, switches):
        self.deleted.append(list(switches))
        return [sw.switch_id for sw in switches if getattr(sw, "switch_id", None)]

    def bulk_add(self, spec):
        self.bulk_adds.append(spec)


class RecordingFinalizeFabricUtils:
    """FabricUtils stand-in that exposes endpoint metadata for finalize calls."""

    def __init__(self, calls):
        self.calls = calls
        self.ep_config_save = SimpleNamespace(path="/config-save", verb=HttpVerbEnum.POST)
        self.ep_switch_deploy = SimpleNamespace(path="/switch-deploy", verb=HttpVerbEnum.POST)
        self.ep_config_deploy = SimpleNamespace(path="/config-deploy", verb=HttpVerbEnum.POST)

    def save_config(self):
        self.calls.append(("save", None))
        return {"DATA": {}, "MESSAGE": "saved", "RETURN_CODE": 200}

    def deploy_switches(self, serials):
        self.calls.append(("deploy_switches", list(serials)))
        return {"DATA": {}, "MESSAGE": "deployed-switches", "RETURN_CODE": 200}

    def deploy_config(self):
        self.calls.append(("deploy_config", None))
        return {"DATA": {}, "MESSAGE": "deployed-config", "RETURN_CODE": 200}


class StaticBootstrapCache:
    """Bootstrap cache stand-in with optional refresh data."""

    def __init__(self, data, refreshed_data=None):
        self.data = data
        self.refreshed_data = refreshed_data if refreshed_data is not None else data
        self.refreshes = 0

    def get_index(self, *, refresh=False):
        if refresh:
            self.refreshes += 1
            return self.refreshed_data
        return self.data

    def wait_for_serials(self, _serial_numbers):
        """Return fixture observations without polling a controller."""
        return self.get_index()


def raise_assertion(message):
    """Raise AssertionError from lambdas assigned to fakes."""
    raise AssertionError(message)


def raise_switch_operation_error(message):
    """Raise SwitchOperationError from lambdas assigned to fakes."""
    raise SwitchOperationError(message)


def _bootstrap_entry(serial="POAP1", hostname="api-host"):
    return {
        "serialNumber": serial,
        "model": "N9K-C93180YC-EX",
        "softwareVersion": "10.3(1)",
        "softwareImage": "nxos64-cs.10.3.1.F.bin",
        "hostname": hostname,
        "gatewayIpMask": "192.0.2.1/24",
        "fingerPrint": "fingerprint",
        "publicKey": "public-key",
        "dhcpBootstrapIp": "192.0.2.50",
        "seedSwitch": False,
        "switchRole": "spine",
        "data": {"models": ["N9K-C93180YC-EX"], "gatewayIpMask": "192.0.2.1/24"},
    }


def _resource(state="merged", *, config=None, check_mode=False, existing=None, output_level="normal", results=None):
    """Build an NDSwitchResourceModule shell without running its controller-querying constructor."""
    nd = FakeND()
    nd.module.check_mode = check_mode
    nd.module.params = {
        "config": config if config is not None else {},
        "fabric": "FAB1",
        "state": state,
        "output_level": output_level,
    }

    resource = NDSwitchResourceModule.__new__(NDSwitchResourceModule)
    resource.log = ListLogger()
    resource.nd = nd
    resource.module = nd.module
    resource.results = results or Results()
    resource.config = nd.module.params["config"]
    resource.fabric = "FAB1"
    resource.state = state
    resource.ctx = SwitchServiceContext(nd=nd, results=resource.results, fabric="FAB1", log=resource.log, save_config=False, deploy_config=False)
    resource.fabric_context = SimpleNamespace(invalidate=lambda: None, switches=[])

    existing_collection = NDConfigCollection(model_class=SwitchDataModel, items=existing or [])
    resource.proposed = NDConfigCollection(model_class=SwitchDataModel)
    resource.inventory = SimpleNamespace(collection=existing_collection, by_ip=lambda: {sw.fabric_management_ip: sw for sw in existing_collection})
    resource.existing = existing_collection
    resource.before = existing_collection.copy()
    resource.sent = NDConfigCollection(model_class=SwitchDataModel)
    resource.sent_adds = []
    resource.proposed_cfgs = []
    resource._plan = None
    resource._check_mode_config_actions = []
    resource.nd_logs = []
    resource.msg = ""
    resource.output = NDOutput(output_level=output_level)
    resource.output.assign(before=resource.before, after=resource.existing)

    resource.discovery = SimpleNamespace(discover=lambda configs: {}, build_proposed=lambda configs, discovered, existing_items: [])
    resource.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: "vxlanIbgp")
    resource.fabric_ops = RecordingFabricOps()
    resource.poap_handler = SimpleNamespace(handle=lambda configs, existing_items=None: None)
    resource.rma_handler = SimpleNamespace(handle=lambda configs, existing_items: None)
    return resource


def test_request_with_retry_policy_applies_and_restores_settings_on_success_and_error():
    """The local request wrapper makes one short attempt and restores RestSend settings."""
    nd = FakeND(data={"ok": True})

    assert _request_with_retry_policy(nd, path="/x", verb="POST", data={"a": 1}) == {"ok": True}
    assert nd.calls[0]["timeout"] == 1
    assert nd.calls[0]["send_interval"] == 1
    assert (nd.rest_send.timeout, nd.rest_send.send_interval) == (300, 5)

    failing = FakeND(exc=ValueError("boom"))
    with pytest.raises(ValueError, match="boom"):
        _request_with_retry_policy(failing, path="/y", verb="POST")
    assert failing.calls[0]["timeout"] == 1
    assert (failing.rest_send.timeout, failing.rest_send.send_interval) == (300, 5)


def test_switch_service_context_api_call_registers_successful_result():
    """api_call sends through the retry wrapper and records result metadata."""
    results = Results()
    nd = FakeND(data={"ok": True})
    ctx = _ctx(nd=nd, results=results)

    response = ctx.api_call(
        ApiCallSpec(
            endpoint=SimpleNamespace(path="/api/test", verb="POST"),
            payload={"payload": True, "password": "secret"},
            action="create",
            op_type=OperationType.CREATE,
            verbosity_level=4,
        )
    )

    assert response["DATA"] == {"ok": True}
    assert nd.calls[0]["timeout"] == 1
    assert results.metadata[0]["action"] == "create"
    assert results.diffs[0]["payload"] is True
    assert results.path == ["/api/test"]
    assert results.verb == [HttpVerbEnum.POST]
    assert results.payload == [{"payload": True, "password": "********"}]
    assert results.diffs[0]["password"] == "********"
    assert results.verbosity_level == [4]
    assert nd.calls[0]["data"]["password"] == "secret"
    assert ctx.inventory_refresh_needed is True


def test_switch_service_context_api_call_keeps_inventory_clean_for_queries():
    """Read-only API calls do not require an exit-path inventory refresh."""
    results = Results()
    nd = FakeND(data={"ok": True})
    ctx = _ctx(nd=nd, results=results)

    ctx.api_call(
        ApiCallSpec(
            endpoint=SimpleNamespace(path="/api/test", verb="GET"),
            payload={},
            action="query",
            op_type=OperationType.QUERY,
        )
    )

    assert ctx.inventory_refresh_needed is False


def test_switch_service_context_api_call_fails_on_request_error_and_unsuccessful_result():
    """api_call turns request/setup failures and unsuccessful results into fail_json."""
    ctx = _ctx(nd=FakeND(exc=ValueError("request failed")))
    with pytest.raises(FailJsonError, match="create switch: request failed"):
        ctx.api_call(
            ApiCallSpec(
                endpoint=SimpleNamespace(path="/api/test", verb="POST"),
                payload={},
                action="create",
                op_type=OperationType.CREATE,
                context="create switch",
            )
        )

    failed_ctx = _ctx(nd=FakeND(result_current={"success": False}, response_current={"DATA": {}, "MESSAGE": "bad", "RETURN_CODE": 500}))
    with pytest.raises(FailJsonError, match="create switch failed"):
        failed_ctx.api_call(
            ApiCallSpec(
                endpoint=SimpleNamespace(path="/api/test", verb="POST"),
                payload={},
                action="create",
                op_type=OperationType.CREATE,
                context="create switch",
            )
        )
    assert failed_ctx.results.path == ["/api/test"]
    assert failed_ctx.results.verb == [HttpVerbEnum.POST]
    assert failed_ctx.results.verbosity_level == [2]


@pytest.mark.parametrize("failure_mode", ["response", "request", "embedded"])
def test_switch_service_context_api_call_reports_prior_accepted_change(failure_mode):
    """A later API failure retains accepted mutation evidence and truthful change status."""
    first_secret = "SyntheticAcceptedSecret!"
    second_secret = "SyntheticRejectedSecret!"
    nd = FakeND(
        response_current={
            "DATA": {"switchPassword": first_secret},
            "MESSAGE": "first add accepted",
            "RETURN_CODE": 200,
        }
    )
    ctx = _ctx(nd=nd, results=Results())

    ctx.api_call(
        ApiCallSpec(
            endpoint=SimpleNamespace(path="/api/add/first", verb="POST"),
            payload={"switchIds": ["SERIAL1"], "password": first_secret},
            action="create",
            op_type=OperationType.CREATE,
            context="add first switch",
        )
    )

    if failure_mode == "response":
        nd._response_current = {"DATA": {}, "MESSAGE": "second add rejected", "RETURN_CODE": 500}
        nd._result_current = {"success": False, "changed": False}
    elif failure_mode == "request":
        nd._exc = ValueError("second add transport failure")
    else:
        nd._response_current = {
            "DATA": {"code": 400, "message": "second add embedded failure"},
            "MESSAGE": "request completed",
            "RETURN_CODE": 200,
        }

    with pytest.raises(FailJsonError):
        ctx.api_call(
            ApiCallSpec(
                endpoint=SimpleNamespace(path="/api/add/second", verb="POST"),
                payload={"switchIds": ["SERIAL2"], "password": second_secret},
                action="create",
                op_type=OperationType.CREATE,
                context="add second switch",
            )
        )

    failure = nd.module.fail_kwargs
    assert failure["changed"] is True
    assert failure["failed"] is True
    assert failure["accepted_operations"] == [{"action": "create", "sequence_number": 1, "changed": True}]
    assert failure["accepted_operations_truncated"] is False
    assert failure["metadata"][0]["action"] == "create"
    assert failure["result"][0]["success"] is True
    if failure_mode == "response":
        assert failure["metadata"][1]["action"] == "create"
        assert failure["result"][1]["success"] is False
    else:
        assert len(failure["metadata"]) == 1
    assert first_secret not in str(failure)
    assert second_secret not in str(failure)


def test_validate_configs_accepts_dict_and_rejects_duplicates():
    """Raw config validation normalizes dict input and rejects duplicate seed IPs."""
    nd = FakeND()
    log = ListLogger()

    configs = SwitchDiffEngine.validate_configs({"seed_ip": "192.0.2.10", "username": "admin", "password": "password"}, "merged", nd, log)
    assert len(configs) == 1
    assert configs[0].role is None

    argspec_normalized_config = SwitchDiffEngine.validate_configs(
        {"seed_ip": "192.0.2.15", "username": "admin", "password": "password", "role": None},
        "merged",
        nd,
        log,
    )
    assert argspec_normalized_config[0].role is None

    sha512_config = SwitchDiffEngine.validate_configs(
        {"seed_ip": "192.0.2.11", "username": "admin", "password": "password", "auth_proto": "SHA_512_AES_256"},
        "merged",
        nd,
        log,
    )
    assert sha512_config[0].auth_proto == "sha-512-aes-256"

    ios_xe_config = SwitchDiffEngine.validate_configs(
        {"seed_ip": "192.0.2.12", "username": "admin", "password": "password", "platform_type": "IOS_XE"},
        "merged",
        nd,
        log,
    )
    assert ios_xe_config[0].platform_type == "ios-xe"

    with pytest.raises(FailJsonError, match="platform_type 'sonic' is not supported"):
        SwitchDiffEngine.validate_configs(
            {"seed_ip": "192.0.2.13", "username": "admin", "password": "password", "platform_type": "sonic"},
            "merged",
            nd,
            log,
        )

    with pytest.raises(FailJsonError, match="platform_type 'apic' is not supported"):
        SwitchDiffEngine.validate_configs(
            {"seed_ip": "192.0.2.14", "username": "admin", "password": "password", "platform_type": "apic"},
            "merged",
            nd,
            log,
        )

    with pytest.raises(FailJsonError, match="Duplicate seed_ip"):
        SwitchDiffEngine.validate_configs(
            [
                {"seed_ip": "192.0.2.10", "username": "admin", "password": "password"},
                {"seed_ip": "192.0.2.10", "username": "admin", "password": "password"},
            ],
            "merged",
            nd,
            log,
        )


def test_validate_configs_redacts_serial_swap_credentials(caplog):
    """Serial-swap validation excludes admin and discovery secrets from diagnostics."""
    admin_password = "SyntheticAdminSecret!"
    poap_password = "SyntheticPoapDiscoverySecret!"
    preprovision_password = "SyntheticPreprovisionDiscoverySecret!"
    nd = FakeND()
    nd.module.no_log_values = {admin_password, poap_password, preprovision_password}
    logger = logging.getLogger("test.switch_validation_redaction")
    config = {
        "seed_ip": "192.0.2.30",
        "role": "leaf",
        "username": "admin",
        "password": admin_password,
        "use_credential_for_write": True,
        "poap": {
            "serial_number": "NEW1",
            "hostname": "leaf-03",
            "discovery_username": "poap-user",
            "discovery_password": poap_password,
        },
        "preprovision": {
            "serial_number": "OLD1",
            "hostname": "leaf-03",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "discovery_username": "preprovision-user",
            "discovery_password": preprovision_password,
            "config_data": {
                "models": ["N9K-C93180YC-EX"],
                "gateway": "192.0.2.1/24",
            },
        },
    }

    with caplog.at_level(logging.ERROR, logger=logger.name), pytest.raises(
        FailJsonError,
        match="use_credential_for_write: true.*serial-swap",
    ):
        SwitchDiffEngine.validate_configs(config, "merged", nd, logger)

    failure_message = nd.module.fail_kwargs["msg"]
    assert "use_credential_for_write: true" in failure_message
    assert "serial-swap operations" in failure_message
    for secret in (admin_password, poap_password, preprovision_password):
        assert secret not in failure_message
        assert secret not in caplog.text
    assert nd.calls == []


def test_validation_error_formatting_omits_legacy_inputs():
    """Pydantic compatibility formatting retains locations without raw input."""

    class LegacyValidationError:
        """Expose the Pydantic v1 errors signature for compatibility coverage."""

        def errors(self, **kwargs):
            if kwargs:
                raise TypeError("legacy errors() accepts no keyword arguments")
            return [
                {
                    "loc": ("preprovision", "discovery_password"),
                    "msg": "Invalid discovery credential",
                    "input": "SyntheticDiscoverySecret!",
                }
            ]

    detail = SwitchDiffEngine._validation_error_message(LegacyValidationError())

    assert detail == "preprovision.discovery_password: Invalid discovery credential"
    assert "SyntheticDiscoverySecret!" not in detail
    assert SwitchDiffEngine._validation_error_message(SimpleNamespace(errors=lambda **_kwargs: [{}])) == "Invalid value"
    assert SwitchDiffEngine._validation_error_message(SimpleNamespace(errors=lambda **_kwargs: [])) == "Invalid configuration"
    assert SwitchDiffEngine._validation_error_message(SimpleNamespace()) == "Invalid configuration"
    assert SwitchDiffEngine._redact_validation_message(SimpleNamespace(), "Safe validation message") == "Safe validation message"


def test_validate_configs_redacts_generic_validation_errors(monkeypatch, caplog):
    """Non-Pydantic validation failures are redacted before both output sinks."""
    secret = "SyntheticEmbeddedSecret!"
    nd = FakeND()
    nd.module.no_log_values = {secret}
    logger = logging.getLogger("test.switch_generic_validation_redaction")

    def reject_config(*_args, **_kwargs):
        raise ValueError(f"Custom validation rejected {secret}")

    monkeypatch.setattr(SwitchConfigModel, "model_validate", reject_config)

    with caplog.at_level(logging.ERROR, logger=logger.name), pytest.raises(FailJsonError, match="Custom validation rejected"):
        SwitchDiffEngine.validate_configs({"seed_ip": "192.0.2.30"}, "merged", nd, logger)

    assert secret not in nd.module.fail_kwargs["msg"]
    assert secret not in caplog.text


def test_validate_configs_without_module_raises_sanitized_value_error():
    """Non-Ansible callers receive useful validation text without submitted values."""
    secret = "SyntheticStandaloneSecret!"

    with pytest.raises(ValueError, match="platform_type 'sonic' is not supported") as exc_info:
        SwitchDiffEngine.validate_configs(
            {
                "seed_ip": "192.0.2.30",
                "username": "admin",
                "password": secret,
                "platform_type": "sonic",
            },
            "merged",
            SimpleNamespace(),
            ListLogger(),
        )

    assert secret not in str(exc_info.value)


def test_switch_argument_spec_exposes_supported_platform_type_choices():
    """Playbook argspec exposes platform_type while excluding unsupported enum values."""
    config_options = SwitchConfigModel.get_argument_spec()["config"]["options"]
    platform_spec = config_options["platform_type"]

    assert "default" not in platform_spec
    assert platform_spec["choices"] == ["nx-os", "ios-xe", "ios-xr", "other"]
    assert config_options["use_credential_for_write"] == {"type": "bool", "default": False}


def test_fabric_capability_validation_rejects_new_campus_leaf_before_writes():
    """Campus VXLAN rejects new NX-OS-default leaf role before discovery/add/config-save can start."""
    config = [{"seed_ip": "192.0.2.10", "username": "admin", "password": "password", "role": "leaf", "preserve_config": False}]
    resource = _resource(state="merged", config=config)
    resource.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: "vxlanCampus")
    resource.discovery = SimpleNamespace(
        discover=lambda configs: raise_assertion("discovery should not run after capability validation failure"),
        build_proposed=lambda configs, discovered, existing: [],
    )
    resource.fabric_ops = SimpleNamespace(save_config=lambda: raise_assertion("configSave should not run after capability validation failure"))

    with pytest.raises(FailJsonError, match="role 'leaf' is not supported for platform_type 'nx-os' in Campus VXLAN"):
        resource.manage_state()


@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize(("version", "allowed"), [("4.2.1.10", False), ("4.3.1.1", True)])
def test_resource_validates_campus_border_spine_using_controller_version(version, allowed, check_mode):
    """Normal and check mode use the actual release before switch discovery or writes."""
    config = _cfg(role="border_spine", platform_type="ios-xe", preserve_config=False)
    resource = _resource(check_mode=check_mode)
    resource.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: "vxlanCampus")
    resource.nd.rest_send.controller_version = version

    if allowed:
        resource._validate_fabric_capabilities([config])
    else:
        with pytest.raises(FailJsonError, match="IOS-XE borderSpine requires ND 4.3.1 or later"):
            resource._validate_fabric_capabilities([config])

    assert resource.nd.calls == []


def test_existing_campus_ios_xe_leaf_omitted_platform_is_idempotent():
    """Existing Campus IOS-XE leaf can omit platform_type during no-op reconciliation."""
    config = [{"seed_ip": "192.0.2.10", "username": "admin", "password": "password", "role": "leaf"}]
    existing = [
        _sw(
            "192.0.2.10",
            "IOSXE1",
            role="leaf",
            additionalData={
                "discoveryStatus": "ok",
                "systemMode": "normal",
                "platformType": "ios-xe",
                "configSyncStatus": "inSync",
            },
        )
    ]
    resource = _resource(state="merged", config=config, existing=existing)
    resource.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: "vxlanCampus")
    resource.discovery = SimpleNamespace(
        discover=lambda configs: raise_assertion("discovery should not run for an existing idempotent switch"),
        build_proposed=lambda configs, discovered, existing_items: [],
    )
    resource.fabric_ops = SimpleNamespace(save_config=lambda: raise_assertion("configSave should not run for an idempotent switch"))

    resource.manage_state()

    assert resource._plan is not None
    assert [cfg.seed_ip for cfg in resource._plan.idempotent] == ["192.0.2.10"]
    assert resource._plan.idempotent[0].platform_type == "ios-xe"
    assert resource.msg == "No switches to merge — fabric already matches desired config"


def test_existing_read_side_platform_omitted_platform_noop_skips_onboarding_validation():
    """Existing idempotent read-side platforms do not require onboarding platform support."""
    config = [{"seed_ip": "192.0.2.10", "username": "admin", "password": "password", "role": "leaf"}]
    existing = [
        _sw(
            "192.0.2.10",
            "SONIC1",
            role="leaf",
            additionalData={
                "discoveryStatus": "ok",
                "systemMode": "normal",
                "platformType": "sonic",
                "configSyncStatus": "inSync",
            },
        )
    ]
    resource = _resource(state="merged", config=config, existing=existing)
    resource.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: "vxlanIbgp")

    resource.manage_state()

    assert resource._plan is not None
    assert [cfg.seed_ip for cfg in resource._plan.idempotent] == ["192.0.2.10"]
    assert resource._plan.idempotent[0].platform_type is None
    assert resource.msg == "No switches to merge — fabric already matches desired config"


def test_existing_read_side_platform_actionable_write_does_not_default_to_nxos():
    """Actionable existing read-side platforms fail before omitted platform_type can default to NX-OS."""
    config = [{"seed_ip": "192.0.2.10", "username": "admin", "password": "password", "role": "spine"}]
    existing = [
        _sw(
            "192.0.2.10",
            "SONIC1",
            role="leaf",
            additionalData={
                "discoveryStatus": "ok",
                "systemMode": "normal",
                "platformType": "sonic",
                "configSyncStatus": "inSync",
            },
        )
    ]
    resource = _resource(state="replaced", config=config, existing=existing)
    resource.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: "vxlanIbgp")
    resource.discovery = SimpleNamespace(
        discover=lambda configs: raise_assertion("discovery should not run for unsupported read-side platform writes"),
        build_proposed=lambda configs, discovered, existing_items: [],
    )

    with pytest.raises(FailJsonError, match="will not default this actionable existing switch to platform_type 'nx-os'"):
        resource.manage_state()


@pytest.mark.parametrize("state", ["replaced", "overridden"])
def test_existing_sonic_role_change_rejects_explicit_nxos_before_removal(state):
    """Inventory platform wins over an explicit conflicting platform before destructive replacement."""
    config = [
        {
            "seed_ip": "192.0.2.10",
            "username": "admin",
            "password": "password",
            "role": "spine",
            "platform_type": "nx-os",
            "preserve_config": False,
        }
    ]
    existing = [
        _sw(
            "192.0.2.10",
            "SONIC1",
            role="leaf",
            additionalData={
                "discoveryStatus": "ok",
                "systemMode": "normal",
                "platformType": "sonic",
                "configSyncStatus": "inSync",
            },
        )
    ]
    resource = _resource(state=state, config=config, existing=existing)
    resource.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: "aimlRouted")
    resource.discovery = SimpleNamespace(
        discover=lambda configs: raise_assertion("discovery should not run for a conflicting inventory platform"),
        build_proposed=lambda configs, discovered, existing_items: [],
    )

    with pytest.raises(FailJsonError, match="reports platform_type 'sonic'.*config requests 'nx-os'"):
        resource.manage_state()

    assert resource.fabric_ops.deleted == []


def test_targeted_delete_rejects_conflicting_sonic_platform_before_removal():
    """Targeted deletion rejects an explicit platform that conflicts with inventory."""
    config = [{"seed_ip": "192.0.2.10", "platform_type": "nx-os"}]
    existing = [
        _sw(
            "192.0.2.10",
            "SONIC1",
            additionalData={
                "discoveryStatus": "ok",
                "systemMode": "normal",
                "platformType": "sonic",
            },
        )
    ]
    resource = _resource(state="deleted", config=config, existing=existing)
    resource.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: "aimlRouted")

    with pytest.raises(FailJsonError, match="reports platform_type 'sonic'.*config requests 'nx-os'"):
        resource.manage_state()

    assert resource.fabric_ops.deleted == []


def test_empty_override_rejects_sonic_inventory_before_removal():
    """Empty override cannot remove a read-only SONiC inventory entry."""
    existing = [
        _sw(
            "192.0.2.10",
            "SONIC1",
            additionalData={
                "discoveryStatus": "ok",
                "systemMode": "normal",
                "platformType": "sonic",
            },
        )
    ]
    resource = _resource(state="overridden", existing=existing)
    resource.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: "aimlRouted")

    with pytest.raises(FailJsonError, match="platform_type 'sonic'.*not supported for switch write operations"):
        resource.manage_state()

    assert resource.fabric_ops.deleted == []


def test_targeted_delete_allows_inventory_without_platform_metadata():
    """Absent inventory platform metadata does not invent a conflict or read-only classification."""
    existing_switch = _sw(
        "192.0.2.10",
        "UNKNOWN1",
        additionalData={
            "discoveryStatus": "ok",
            "systemMode": "normal",
        },
    )
    resource = _resource(
        state="deleted",
        config=[{"seed_ip": "192.0.2.10"}],
        existing=[existing_switch],
    )
    resource.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: "aimlRouted")

    resource.manage_state()

    assert resource.fabric_ops.deleted == [[existing_switch]]


@pytest.mark.parametrize(
    ("version", "role"),
    [
        (version, role)
        for version, roles in (("4.2.1.10", ("leaf", "spine", "border")), ("4.3.1.1", ("leaf", "spine", "border", "border_spine")))
        for role in roles
    ],
)
def test_fabric_capability_validation_allows_campus_ios_xe_roles(version, role):
    """Campus IOS-XE role support follows the controller release."""
    capability = validate_switch_configs_for_fabric_type(
        "Campus_AK", "vxlanCampus", [_cfg(role=role, platform_type="ios-xe", preserve_config=False)], controller_version=version
    )

    assert capability.family == "Campus VXLAN"


@pytest.mark.parametrize("version", ["4.2.1.10", "4.3.1.1"])
@pytest.mark.parametrize("role", ["border_gateway", "border_gateway_spine", "border_gateway_super_spine"])
def test_fabric_capability_validation_allows_campus_nxos_border_gateway_roles(version, role):
    """Campus VXLAN accepts border-gateway roles for NX-OS switches."""
    capability = validate_switch_configs_for_fabric_type(
        "Campus_AK", "vxlanCampus", [_cfg(role=role, platform_type="nx-os", preserve_config=False)], controller_version=version
    )

    assert capability.family == "Campus VXLAN"


def test_fabric_capability_validation_rejects_campus_ios_xe_border_gateway():
    """Campus VXLAN rejects border-gateway roles for IOS-XE switches."""
    with pytest.raises(SwitchFabricCapabilityError, match="role 'borderGateway' is not supported for platform_type 'ios-xe' in Campus VXLAN"):
        validate_switch_configs_for_fabric_type(
            "Campus_AK",
            "vxlanCampus",
            [_cfg(role="border_gateway", platform_type="ios-xe", preserve_config=False)],
        )


def test_fabric_capability_validation_rejects_campus_nxos_leaf():
    """Campus VXLAN rejects leaf role for NX-OS switches."""
    with pytest.raises(SwitchFabricCapabilityError, match="role 'leaf' is not supported for platform_type 'nx-os' in Campus VXLAN"):
        validate_switch_configs_for_fabric_type(
            "Campus_AK",
            "vxlanCampus",
            [_cfg(role="leaf", platform_type="nx-os", preserve_config=False)],
        )


@pytest.mark.parametrize("version", ["4.2.0", "4.2.1.10", "4.3.0", None, "unknown"])
def test_fabric_capability_validation_rejects_campus_ios_border_spine_without_supported_release(version):
    """Border Spine is unavailable on 4.2 and must not be guessed when version is unknown."""
    with pytest.raises(SwitchFabricCapabilityError, match="IOS-XE borderSpine requires ND 4.3.1 or later"):
        validate_switch_configs_for_fabric_type(
            "Campus_AK", "vxlanCampus", [_cfg(role="border_spine", platform_type="ios-xe", preserve_config=False)], controller_version=version
        )


def test_campus_role_set_is_derived_from_platform_role_sets():
    """The Campus-wide role catalog adds no roles outside its platform catalogs."""
    assert CAMPUS_VXLAN_ROLES == CAMPUS_VXLAN_IOS_XE_ROLES | CAMPUS_VXLAN_NX_OS_ROLES


def test_fabric_capability_validation_allows_campus_ios_border_spine_on_exact_431_release():
    """Border Spine starts at ND 4.3.1, not at the later build suffix."""
    capability = validate_switch_configs_for_fabric_type(
        "Campus_AK", "vxlanCampus", [_cfg(role="border_spine", platform_type="ios-xe", preserve_config=False)], controller_version="4.3.1"
    )

    assert capability.family == "Campus VXLAN"


@pytest.mark.parametrize("version", ["4.2.1.10", "4.3.1.1"])
@pytest.mark.parametrize("role", ["leaf", "spine", "border", "border_spine"])
def test_fabric_capability_validation_rejects_campus_ios_roles_on_nxos(version, role):
    """Catalyst-only Campus roles must not pass for Nexus switches."""
    with pytest.raises(SwitchFabricCapabilityError, match="not supported for platform_type 'nx-os' in Campus VXLAN"):
        validate_switch_configs_for_fabric_type(
            "Campus_AK", "vxlanCampus", [_cfg(role=role, platform_type="nx-os", preserve_config=False)], controller_version=version
        )


@pytest.mark.parametrize("version", ["4.2.1.10", "4.3.1.1"])
@pytest.mark.parametrize("role", ["border_gateway", "border_gateway_spine", "border_gateway_super_spine"])
def test_fabric_capability_validation_rejects_campus_nxos_roles_on_ios(version, role):
    """Nexus-only Campus roles must not pass for Catalyst switches."""
    with pytest.raises(SwitchFabricCapabilityError, match="not supported for platform_type 'ios-xe' in Campus VXLAN"):
        validate_switch_configs_for_fabric_type(
            "Campus_AK", "vxlanCampus", [_cfg(role=role, platform_type="ios-xe", preserve_config=False)], controller_version=version
        )


@pytest.mark.parametrize(
    ("role", "api_role"),
    [
        ("border", "border"),
        ("border_spine", "borderSpine"),
        ("border_gateway", "borderGateway"),
        ("border_gateway_spine", "borderGatewaySpine"),
        ("border_gateway_super_spine", "borderGatewaySuperSpine"),
    ],
)
def test_campus_roles_serialize_to_change_roles_api(role, api_role):
    """Explicit public role spellings reach the Manage API in its camel-case form."""
    nd = FakeND()
    ctx = _ctx(nd=nd)
    fabric_ops = SwitchFabricOps(ctx, fabric_utils=SimpleNamespace())

    fabric_ops.bulk_update_roles([("SW1", _cfg(role=role))])

    assert nd.calls[-1]["data"] == {"switchRoles": [{"switchId": "SW1", "role": api_role}]}


@pytest.mark.parametrize(
    ("platform_type", "role", "api_role"),
    [
        ("ios-xe", "leaf", "leaf"),
        ("ios-xe", "spine", "spine"),
        ("ios-xe", "border", "border"),
        ("ios-xe", "border_spine", "borderSpine"),
        ("nx-os", "border_gateway", "borderGateway"),
        ("nx-os", "border_gateway_spine", "borderGatewaySpine"),
        ("nx-os", "border_gateway_super_spine", "borderGatewaySuperSpine"),
    ],
)
def test_campus_roles_serialize_to_add_switch_api(platform_type, role, api_role):
    """Every documented Campus role is preserved in the submitted add request."""
    nd = FakeND()
    fabric_ops = SwitchFabricOps(_ctx(nd=nd), fabric_utils=SimpleNamespace())
    cfg = _cfg(role=role, platform_type=platform_type, preserve_config=False)

    fabric_ops.bulk_add(
        BulkAddSpec(
            switches=[
                (
                    cfg,
                    {"hostname": "sw1", "ip": cfg.seed_ip, "serialNumber": "SW1", "model": "N9K-C93180YC-EX", "softwareVersion": "10.3(1)"},
                )
            ],
            username="admin",
            password="password",
            auth_proto="MD5",
            platform_type=platform_type,
            preserve_config=False,
        )
    )

    assert nd.calls[-1]["data"]["switches"][0]["switchRole"] == api_role


def test_fabric_capability_validation_allows_unspecified_role():
    """Omitted role is allowed so the controller can apply its default."""
    capability = validate_switch_configs_for_fabric_type(
        "Campus_AK",
        "vxlanCampus",
        [_cfg_without_role(preserve_config=False)],
    )

    assert capability.family == "Campus VXLAN"


def test_switch_config_rejects_explicit_null_role():
    """Explicit role=None is invalid; omit the key to use the controller default."""
    with pytest.raises(ValidationError, match="role cannot be null"):
        _cfg(role=None)


@pytest.mark.parametrize(
    ("fabric_type", "expected"),
    [
        ("vxlanCampus", False),
        ("vxlanIbgp", False),
        ("vxlanEbgp", False),
        ("externalConnectivity", True),
        ("aimlVxlanIbgp", True),
        ("aimlVxlanEbgp", False),
        ("aimlRouted", False),
    ],
)
def test_fabric_capability_validation_defaults_preserve_config_by_fabric(fabric_type, expected):
    """Each fabric resolves an omitted preserve_config to its documented default."""
    cfg = _cfg_without_role()

    validate_switch_configs_for_fabric_type("FAB1", fabric_type, [cfg])

    assert cfg.preserve_config is expected


def test_ibgp_role_sets_separate_greenfield_and_brownfield_contracts():
    """The two dual-mode VXLAN families encode their documented role differences."""
    assert SUPER_SPINE_ROLES <= DATA_CENTER_VXLAN_IBGP_GREENFIELD_ROLES
    assert SUPER_SPINE_ROLES.isdisjoint(DATA_CENTER_VXLAN_IBGP_BROWNFIELD_ROLES)
    assert SwitchRole.TOR in DATA_CENTER_VXLAN_IBGP_BROWNFIELD_ROLES
    assert SwitchRole.BORDER_SPINE in AI_VXLAN_IBGP_BROWNFIELD_ROLES
    assert SwitchRole.TOR not in AI_VXLAN_IBGP_BROWNFIELD_ROLES
    assert SUPER_SPINE_ROLES.isdisjoint(AI_VXLAN_IBGP_BROWNFIELD_ROLES)


@pytest.mark.parametrize("role", ["border_spine", "border_gateway_spine", "tor"])
def test_data_center_ibgp_brownfield_allows_documented_roles(role):
    """Data Center iBGP brownfield accepts spine combinations and incremental ToR."""
    capability = validate_switch_configs_for_fabric_type(
        "DC1",
        "vxlanIbgp",
        [_cfg(role=role, preserve_config=True)],
    )

    assert capability.family == "Data Center VXLAN iBGP"


@pytest.mark.parametrize("role", ["super_spine", "border_super_spine", "border_gateway_super_spine"])
def test_data_center_ibgp_brownfield_rejects_super_spine_roles(role):
    """Preserved Data Center iBGP imports reject every Super Spine variant."""
    with pytest.raises(SwitchFabricCapabilityError, match="with preserve_config 'true'"):
        validate_switch_configs_for_fabric_type(
            "DC1",
            "vxlanIbgp",
            [_cfg(role=role, preserve_config=True)],
        )


@pytest.mark.parametrize("role", ["super_spine", "border_super_spine", "border_gateway_super_spine", "tor"])
def test_data_center_ibgp_greenfield_allows_documented_roles(role):
    """Data Center iBGP greenfield retains Super Spine and ToR support."""
    cfg = _cfg(role=role)

    validate_switch_configs_for_fabric_type("DC1", "vxlanIbgp", [cfg])

    assert cfg.preserve_config is False


@pytest.mark.parametrize("role", ["access", "aggregation", "edge_router", "core_router"])
def test_data_center_ibgp_rejects_non_vxlan_roles(role):
    """Data Center iBGP does not inherit Classic or External router roles."""
    with pytest.raises(SwitchFabricCapabilityError, match="with preserve_config 'false'"):
        validate_switch_configs_for_fabric_type(
            "DC1",
            "vxlanIbgp",
            [_cfg(role=role, preserve_config=False)],
        )


@pytest.mark.parametrize("preserve_config", [None, True])
@pytest.mark.parametrize("role", ["border_spine", "border_gateway_spine"])
def test_ai_ibgp_brownfield_allows_documented_spine_roles(role, preserve_config):
    """AI iBGP omitted and explicit preservation use the brownfield role set."""
    cfg = _cfg(role=role) if preserve_config is None else _cfg(role=role, preserve_config=preserve_config)

    capability = validate_switch_configs_for_fabric_type("AI1", "aimlVxlanIbgp", [cfg])

    assert capability.family == "AI VXLAN iBGP"
    assert cfg.preserve_config is True


@pytest.mark.parametrize("preserve_config", [None, True])
@pytest.mark.parametrize("role", ["tor", "super_spine", "border_super_spine", "border_gateway_super_spine"])
def test_ai_ibgp_brownfield_rejects_tor_and_super_spine_roles(role, preserve_config):
    """AI iBGP defaults and explicit preservation reject unsupported brownfield roles."""
    cfg = _cfg(role=role) if preserve_config is None else _cfg(role=role, preserve_config=preserve_config)

    with pytest.raises(SwitchFabricCapabilityError, match="with preserve_config 'true'"):
        validate_switch_configs_for_fabric_type("AI1", "aimlVxlanIbgp", [cfg])


@pytest.mark.parametrize("role", ["tor", "super_spine", "border_super_spine", "border_gateway_super_spine"])
def test_ai_ibgp_greenfield_allows_documented_roles(role):
    """AI iBGP greenfield retains ToR and Super Spine support."""
    capability = validate_switch_configs_for_fabric_type(
        "AI1",
        "aimlVxlanIbgp",
        [_cfg(role=role, preserve_config=False)],
    )

    assert capability.family == "AI VXLAN iBGP"


def test_ai_ibgp_greenfield_rejects_brownfield_only_border_spine():
    """AI iBGP Border Spine is accepted only for preserved brownfield import."""
    with pytest.raises(SwitchFabricCapabilityError, match="with preserve_config 'false'"):
        validate_switch_configs_for_fabric_type(
            "AI1",
            "aimlVxlanIbgp",
            [_cfg(role="border_spine", preserve_config=False)],
        )


@pytest.mark.parametrize("fabric_type", ["externalConnectivity", "external"])
@pytest.mark.parametrize("platform_type", ["nx-os", "ios-xe", "ios-xr", "other"])
def test_fabric_capability_validation_allows_external_connectivity_platforms(fabric_type, platform_type):
    """External and Inter-Fabric Connectivity accepts all supported switch platform types."""
    cfg = _cfg_without_role(platform_type=platform_type)

    capability = validate_switch_configs_for_fabric_type("EXTERNAL_A", fabric_type, [cfg])

    assert capability.family == "External"
    assert cfg.platform_type == platform_type
    assert cfg.preserve_config is True


@pytest.mark.parametrize(
    ("fabric_type", "family"),
    [
        ("vxlanEbgp", "Data Center VXLAN eBGP"),
        ("aimlVxlanEbgp", "AI VXLAN eBGP"),
        ("aimlRouted", "AI Routed"),
    ],
)
def test_fabric_capability_validation_rejects_ebgp_preserve_config_true(fabric_type, family):
    """Data Center VXLAN eBGP fabrics reject brownfield preserve_config=true."""
    with pytest.raises(SwitchFabricCapabilityError, match=f"preserve_config 'true' is not supported for {family}"):
        validate_switch_configs_for_fabric_type(
            "FAB1",
            fabric_type,
            [_cfg_without_role(preserve_config=True)],
        )


def test_fabric_capability_validation_rejects_matrix_entries_outside_exposure_gate():
    """Matrix entries outside the explicit exposure gate are blocked."""
    gated_fabric_types = sorted(set(CAPABILITY_BY_FABRIC_TYPE).difference(SUPPORTED_SWITCH_ONBOARDING_FABRIC_TYPES))

    assert gated_fabric_types
    for fabric_type in gated_fabric_types:
        with pytest.raises(
            SwitchFabricCapabilityError,
            match=(
                "currently supports switch onboarding only for these fabric families: "
                "AI Routed, AI VXLAN eBGP, AI VXLAN iBGP, Campus VXLAN, "
                "Data Center VXLAN eBGP, Data Center VXLAN iBGP, External"
            ),
        ):
            validate_switch_configs_for_fabric_type(
                "FAB1",
                fabric_type,
                [_cfg_without_role()],
            )


def test_fabric_capability_validation_rejects_unknown_fabric_type():
    """Fabric types outside the matrix and exposure gate are blocked."""
    with pytest.raises(
        SwitchFabricCapabilityError,
        match=(
            "currently supports switch onboarding only for these fabric families: "
            "AI Routed, AI VXLAN eBGP, AI VXLAN iBGP, Campus VXLAN, "
            "Data Center VXLAN eBGP, Data Center VXLAN iBGP"
        ),
    ):
        validate_switch_configs_for_fabric_type(
            "FAB1",
            "futureFabricType",
            [_cfg_without_role()],
        )


@pytest.mark.parametrize(
    ("fabric_type", "family", "role", "preserve_config"),
    [
        ("aimlVxlanIbgp", "AI VXLAN iBGP", "border_gateway", True),
        ("aimlVxlanIbgp", "AI VXLAN iBGP", "leaf", False),
        ("aimlVxlanEbgp", "AI VXLAN eBGP", "border_gateway", False),
        ("aimlRouted", "AI Routed", "border", False),
    ],
)
def test_fabric_capability_validation_allows_ai_fabrics(fabric_type, family, role, preserve_config):
    """AI fabric families accept their documented NX-OS role and preserve-config combinations."""
    capability = validate_switch_configs_for_fabric_type(
        "AI_FABRIC",
        fabric_type,
        [_cfg(role=role, platform_type="nx-os", preserve_config=preserve_config)],
    )

    assert capability.family == family


@pytest.mark.parametrize(
    ("fabric_type", "family"),
    [
        ("aimlVxlanIbgp", "AI VXLAN iBGP"),
        ("aimlVxlanEbgp", "AI VXLAN eBGP"),
    ],
)
def test_ai_vxlan_rma_passes_fabric_validation(fabric_type, family):
    """Both AI VXLAN variants retain RMA under the existing replacement contract."""
    cfg = _cfg(
        "192.0.2.50",
        platform_type="nx-os",
        rma=[{"new_serial_number": "RMANEW"}],
    )

    capability = validate_switch_configs_for_fabric_type("AI_FABRIC", fabric_type, [cfg])
    plan = SwitchDiffEngine.compute_changes(
        [cfg],
        [_sw(cfg.seed_ip, "RMAOLD")],
        ListLogger(),
    )

    assert capability.family == family
    assert plan.to_rma == [cfg]


def test_fabric_capability_validation_rejects_ai_routed_border_gateway():
    """AI Routed rejects the VXLAN-only border-gateway role."""
    with pytest.raises(
        SwitchFabricCapabilityError,
        match="role 'borderGateway' is not supported for platform_type 'nx-os' in AI Routed",
    ):
        validate_switch_configs_for_fabric_type(
            "AIRouted_AK",
            "aimlRouted",
            [_cfg(role="border_gateway", platform_type="nx-os", preserve_config=False)],
        )


def test_compute_changes_classifies_normal_switches():
    """Normal switch diffing covers add, update, migration, idempotent, and delete buckets."""
    existing = [
        _sw("192.0.2.10", "IDEMP", role="leaf"),
        _sw("192.0.2.11", "UPDATE", role="spine"),
        _sw("192.0.2.12", "MIGRATE", role="leaf", system_mode="migration"),
        _sw("192.0.2.99", "DELETE", role="leaf"),
    ]
    proposed = [
        _cfg("192.0.2.10", role="leaf"),
        _cfg("192.0.2.11", role="leaf"),
        _cfg("192.0.2.12", role="leaf"),
        _cfg("192.0.2.13", role="leaf"),
    ]

    plan = SwitchDiffEngine.compute_changes(proposed, existing, ListLogger())

    assert [cfg.seed_ip for cfg in plan.idempotent] == ["192.0.2.10"]
    assert [cfg.seed_ip for cfg in plan.to_update] == ["192.0.2.11"]
    assert [cfg.seed_ip for cfg in plan.migration_mode] == ["192.0.2.12"]
    assert [cfg.seed_ip for cfg in plan.to_add] == ["192.0.2.13"]
    assert [sw.switch_id for sw in plan.to_delete] == ["DELETE"]


def test_compute_changes_omitted_role_is_idempotent_for_existing_switch_role():
    """Omitted role means do not enforce role drift against existing inventory."""
    existing = [_sw("192.0.2.10", "IDEMP", role="spine")]
    proposed = [_cfg_without_role("192.0.2.10")]

    plan = SwitchDiffEngine.compute_changes(proposed, existing, ListLogger())

    assert [cfg.seed_ip for cfg in plan.idempotent] == ["192.0.2.10"]
    assert not plan.to_update


def test_compute_changes_classifies_poap_preprovision_swap_and_rma():
    """Special operation diffing covers all switch lifecycle buckets."""
    poap_new = _cfg("192.0.2.20", poap={"serial_number": "POAPNEW", "hostname": "poap-new"})
    poap_match = _cfg("192.0.2.21", poap={"serial_number": "POAPMATCH", "hostname": "poap-match"})
    poap_reachable_mismatch = _cfg("192.0.2.22", poap={"serial_number": "POAPNEW2", "hostname": "poap-readd"})
    poap_unreachable_mismatch = _cfg("192.0.2.23", poap={"serial_number": "POAPNEW3", "hostname": "poap-bootstrap"})
    preprov_new = _cfg(
        "192.0.2.30",
        preprovision={
            "serial_number": "PRENEW",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "pre-new",
            "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
        },
    )
    preprov_match = _cfg(
        "192.0.2.31",
        preprovision={
            "serial_number": "PREMATCH",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "pre-match",
            "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
        },
    )
    preprov_unreachable_mismatch = _cfg(
        "192.0.2.32",
        preprovision={
            "serial_number": "PRENEW2",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "pre-unreachable",
            "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
        },
    )
    preprov_reachable_mismatch = _cfg(
        "192.0.2.33",
        preprovision={
            "serial_number": "PRENEW3",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "pre-readd",
            "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
        },
    )
    swap = _cfg(
        "192.0.2.40",
        poap={"serial_number": "SWAPNEW", "hostname": "swap"},
        preprovision={
            "serial_number": "SWAPOLD",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "swap",
            "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
        },
    )
    rma = _cfg("192.0.2.50", rma=[{"new_serial_number": "RMANEW"}])

    existing = [
        _sw("192.0.2.21", "POAPMATCH", hostname="poap-match"),
        _sw("192.0.2.22", "POAPOLD", discovery_status="ok"),
        _sw("192.0.2.23", "POAPOLD2", discovery_status="unreachable"),
        _sw("192.0.2.31", "PREMATCH", hostname="pre-match"),
        _sw("192.0.2.32", "PREOLD", discovery_status="unreachable"),
        _sw("192.0.2.33", "PREOLD2", discovery_status="ok"),
    ]

    plan = SwitchDiffEngine.compute_changes(
        [
            poap_new,
            poap_match,
            poap_reachable_mismatch,
            poap_unreachable_mismatch,
            preprov_new,
            preprov_match,
            preprov_unreachable_mismatch,
            preprov_reachable_mismatch,
            swap,
            rma,
        ],
        existing,
        ListLogger(),
    )

    assert [cfg.seed_ip for cfg in plan.to_bootstrap] == ["192.0.2.20", "192.0.2.23"]
    assert [cfg.seed_ip for cfg in plan.normal_readd] == ["192.0.2.22", "192.0.2.33"]
    assert [cfg.seed_ip for cfg in plan.to_preprovision] == ["192.0.2.30", "192.0.2.32"]
    assert [cfg.seed_ip for cfg in plan.idempotent] == ["192.0.2.21", "192.0.2.31"]
    assert [cfg.seed_ip for cfg in plan.to_swap] == ["192.0.2.40"]
    assert [cfg.seed_ip for cfg in plan.to_rma] == ["192.0.2.50"]
    assert {sw.fabric_management_ip for sw in plan.to_delete_existing} == {"192.0.2.22", "192.0.2.23", "192.0.2.32", "192.0.2.33"}


@pytest.mark.parametrize("fabric_type", ["aimlVxlanIbgp", "aimlVxlanEbgp"])
@pytest.mark.parametrize(
    ("operation", "expected_bucket"),
    [
        ("poap", "to_bootstrap"),
        ("preprovision", "to_preprovision"),
        ("fulfillment", "to_swap"),
    ],
)
def test_ai_vxlan_onboarding_operations_select_expected_path(fabric_type, operation, expected_bucket):
    """AI VXLAN iBGP and eBGP allow each special onboarding path."""
    seed_ip = "192.0.2.60"
    config = {
        "seed_ip": seed_ip,
        "role": "leaf",
        "platform_type": "nx-os",
        "username": "admin",
        "password": "password",
    }
    existing = []
    if operation == "poap":
        config["poap"] = {"serial_number": "POAPNEW", "hostname": "poap-new"}
    elif operation == "preprovision":
        config["preprovision"] = {
            "serial_number": "PREPROVISIONED",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "preprovisioned",
            "config_data": {
                "models": ["N9K-C93180YC-EX"],
                "gateway": "192.0.2.1/24",
            },
        }
    else:
        config["poap"] = {"serial_number": "PHYSICAL", "hostname": "fulfilled"}
        config["preprovision"] = {
            "serial_number": "PREPROVISIONED",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "fulfilled",
            "config_data": {
                "models": ["N9K-C93180YC-EX"],
                "gateway": "192.0.2.1/24",
            },
        }
        existing = [_sw(seed_ip, "PREPROVISIONED")]

    resource = _resource(
        state="merged",
        config=[config],
        check_mode=True,
        existing=existing,
    )
    resource.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: fabric_type)

    resource.manage_state()

    assert resource._plan is not None
    assert [cfg.seed_ip for cfg in getattr(resource._plan, expected_bucket)] == [seed_ip]
    assert all(not getattr(resource._plan, bucket) for bucket in ("to_bootstrap", "to_preprovision", "to_swap") if bucket != expected_bucket)
    assert resource.nd.calls == []


def test_bootstrap_cache_caches_refreshes_and_invalidates(monkeypatch):
    """BootstrapCache queries once, refreshes on demand, and can be invalidated."""
    calls = []

    def fake_query(_nd, fabric, _log):
        calls.append(fabric)
        return [{"serialNumber": f"SERIAL{len(calls)}"}]

    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.manage_switches.nd_switch_resources.query_bootstrap_switches",
        fake_query,
    )
    cache = BootstrapCache(FakeND(), "FAB1", ListLogger())

    assert cache.get_index() == {"SERIAL1": {"serialNumber": "SERIAL1"}}
    assert cache.get_index() == {"SERIAL1": {"serialNumber": "SERIAL1"}}
    assert calls == ["FAB1"]
    assert cache.get_index(refresh=True) == {"SERIAL2": {"serialNumber": "SERIAL2"}}
    cache.invalidate()
    assert cache.get_index() == {"SERIAL3": {"serialNumber": "SERIAL3"}}


def test_bulk_discover_success_and_not_reachable_failure():
    """Bulk discovery extracts switches and fails early on notReachable API data."""
    success_data = {"switches": [{"ip": "192.0.2.10", "serialNumber": "SERIAL1", "status": "ok", "hostname": "leaf1"}]}
    service = SwitchDiscoveryService(_ctx(nd=FakeND(data=success_data, response_current={"DATA": success_data, "RETURN_CODE": 200})))

    result = service.bulk_discover(
        DiscoveryBatchSpec(
            switches=[_cfg("192.0.2.10")],
            username="admin",
            password="password",
            auth_proto="MD5",
            platform_type="nx-os",
        )
    )

    assert result["192.0.2.10"]["serialNumber"] == "SERIAL1"

    failure_data = {"warning": "not reachable", "switches": [{"ip": "192.0.2.11", "status": "notReachable"}]}
    failing_service = SwitchDiscoveryService(_ctx(nd=FakeND(data=failure_data, response_current={"DATA": failure_data, "RETURN_CODE": 200})))
    with pytest.raises(FailJsonError, match="Switch discovery failed: not reachable"):
        failing_service.bulk_discover(
            DiscoveryBatchSpec(
                switches=[_cfg("192.0.2.11")],
                username="admin",
                password="password",
                auth_proto="MD5",
                platform_type="nx-os",
            )
        )


def test_switch_fabric_ops_bulk_add_delete_credentials_roles_and_finalize():
    """SwitchFabricOps records expected API calls for common fabric operations."""
    nd = FakeND()
    ctx = _ctx(nd=nd, results=Results())
    fabric_ops = SwitchFabricOps(ctx, fabric_utils=SimpleNamespace(save_config=lambda: None, deploy_switches=lambda serials: None, deploy_config=lambda: None))

    fabric_ops.bulk_add(
        BulkAddSpec(
            switches=[
                (
                    _cfg_without_role("192.0.2.10"),
                    {
                        "hostname": "leaf1",
                        "ip": "192.0.2.10",
                        "serialNumber": "SERIAL1",
                        "model": "N9K-C93180YC-EX",
                        "softwareVersion": "10.3(1)",
                    },
                )
            ],
            username="admin",
            password="password",
            auth_proto="MD5",
            platform_type="nx-os",
            preserve_config=False,
            use_credential_for_write=True,
        )
    )
    assert ctx.results.metadata[-1]["action"] == "create"
    assert "switchRole" not in nd.calls[-1]["data"]["switches"][0]
    assert nd.calls[-1]["data"]["useCredentialForWrite"] is True

    deleted = fabric_ops.bulk_delete([_sw("192.0.2.10", "SERIAL1")])
    assert deleted == ["SERIAL1"]
    assert ctx.results.metadata[-1]["action"] == "delete"

    fabric_ops.bulk_save_credentials([("SERIAL1", _cfg("192.0.2.10"))])
    assert ctx.results.metadata[-1]["action"] == "save_credentials"

    fabric_ops.bulk_update_roles([("SERIAL1", _cfg("192.0.2.10", role="spine"))])
    assert ctx.results.metadata[-1]["action"] == "update_role"

    fabric_ops.finalize(["SERIAL1"])


def test_switch_fabric_ops_bulk_add_defaults_write_credential_selection_to_false():
    """Normal discovery sends the ND 4.3 default when the playbook omits the option."""
    nd = FakeND()
    fabric_ops = SwitchFabricOps(
        _ctx(nd=nd, results=Results()),
        fabric_utils=SimpleNamespace(save_config=lambda: None, deploy_switches=lambda serials: None, deploy_config=lambda: None),
    )

    fabric_ops.bulk_add(
        BulkAddSpec(
            switches=[
                (
                    _cfg_without_role("192.0.2.10"),
                    {
                        "hostname": "leaf1",
                        "ip": "192.0.2.10",
                        "serialNumber": "SERIAL1",
                        "model": "N9K-C93180YC-EX",
                        "softwareVersion": "10.3(1)",
                    },
                )
            ],
            username="admin",
            password="password",
            auth_proto="MD5",
            platform_type="nx-os",
            preserve_config=False,
        )
    )

    assert nd.calls[-1]["data"]["useCredentialForWrite"] is False


def test_switch_fabric_ops_bulk_delete_without_serial_is_noop_and_bulk_add_validates_discovery_fields():
    """Fabric ops fail fast for invalid add data and ignore delete entries without serials."""
    fabric_ops = SwitchFabricOps(
        _ctx(), fabric_utils=SimpleNamespace(save_config=lambda: None, deploy_switches=lambda serials: None, deploy_config=lambda: None)
    )

    assert fabric_ops.bulk_delete([SimpleNamespace(fabric_management_ip="192.0.2.10")]) == []

    with pytest.raises(SwitchOperationError, match="Switch missing required fields"):
        fabric_ops.bulk_add(
            BulkAddSpec(
                switches=[(_cfg("192.0.2.10"), {"ip": "192.0.2.10"})],
                username="admin",
                password="password",
                auth_proto="MD5",
                platform_type="nx-os",
                preserve_config=False,
            )
        )


def test_switch_fabric_ops_bulk_delete_wraps_api_failures():
    """Delete API failures are raised as SwitchOperationError."""
    fabric_ops = SwitchFabricOps(_ctx(nd=FakeND(exc=ValueError("transport down"))), fabric_utils=SimpleNamespace())

    with pytest.raises(SwitchOperationError, match="Bulk delete failed"):
        fabric_ops.bulk_delete([_sw("192.0.2.10", "SERIAL1")])


def test_bulk_discover_rejects_not_manageable_and_missing_identifiers():
    """Discovery fails early for unusable controller response rows."""
    not_manageable = {"switches": [{"ip": "192.0.2.20", "serialNumber": "BAD1", "status": "notManageable", "statusReason": "unsupported"}]}
    service = SwitchDiscoveryService(_ctx(nd=FakeND(data=not_manageable, response_current={"DATA": not_manageable, "RETURN_CODE": 200})))
    with pytest.raises(FailJsonError, match="not manageable: unsupported"):
        service.bulk_discover(DiscoveryBatchSpec([_cfg("192.0.2.20")], "admin", "password", "MD5", "nx-os"))

    missing_serial = {"switches": [{"ip": "192.0.2.21", "status": "ok"}]}
    service = SwitchDiscoveryService(_ctx(nd=FakeND(data=missing_serial, response_current={"DATA": missing_serial, "RETURN_CODE": 200})))
    with pytest.raises(FailJsonError, match="missing serial number"):
        service.bulk_discover(DiscoveryBatchSpec([_cfg("192.0.2.21")], "admin", "password", "MD5", "nx-os"))

    missing_ip = {"switches": [{"serialNumber": "NOIP", "status": "ok"}]}
    service = SwitchDiscoveryService(_ctx(nd=FakeND(data=missing_ip, response_current={"DATA": missing_ip, "RETURN_CODE": 200})))
    with pytest.raises(FailJsonError, match="missing IP address"):
        service.bulk_discover(DiscoveryBatchSpec([_cfg("192.0.2.22")], "admin", "password", "MD5", "nx-os"))


def test_discover_groups_credentials_and_build_proposed_fallbacks(monkeypatch):
    """Discovery groups by credentials and proposed models use discovery or existing inventory."""
    service = SwitchDiscoveryService(_ctx())
    seen_batches = []

    def fake_bulk_discover(spec):
        seen_batches.append([sw.seed_ip for sw in spec.switches])
        return {
            sw.seed_ip: {"ip": sw.seed_ip, "serialNumber": f"SERIAL-{idx}", "hostname": f"host-{idx}", "role": "leaf"} for idx, sw in enumerate(spec.switches)
        }

    monkeypatch.setattr(service, "bulk_discover", fake_bulk_discover)
    discovered = service.discover([_cfg("192.0.2.10"), _cfg("192.0.2.11", username="other")])

    assert sorted(discovered) == ["192.0.2.10", "192.0.2.11"]
    assert seen_batches == [["192.0.2.10"], ["192.0.2.11"]]

    existing = [_sw("192.0.2.12", "EXISTING", role="leaf")]
    proposed = service.build_proposed(
        [_cfg("192.0.2.10", role="spine"), _cfg("192.0.2.12", role="border")],
        {"192.0.2.10": {"ip": "192.0.2.10", "serialNumber": "NEW1", "hostname": "new1", "role": "leaf"}},
        existing,
    )
    assert [sw.switch_id for sw in proposed] == ["NEW1", "EXISTING"]
    assert [sw.switch_role for sw in proposed] == ["spine", "border"]

    with pytest.raises(FailJsonError, match="not discovered and not found"):
        service.build_proposed([_cfg("192.0.2.99")], {}, existing)


def test_post_add_processing_waits_saves_updates_roles_and_finalize_paths():
    """Post-add processing covers wait kwargs, role update, finalize, and failure branches."""
    ctx = _ctx()
    ctx.save_config = True
    ctx.deploy_config = True
    ops = SwitchFabricOps(ctx, fabric_utils=RecordingFinalizeFabricUtils([]))
    wait = RecordingWait()
    ops.post_add_processing(
        PostAddProcessingSpec(
            switch_actions=[("SERIAL1", _cfg("192.0.2.10", preserve_config=True))],
            wait_utils=wait,
            context="merged",
            skip_greenfield_check=True,
            update_roles=True,
        )
    )
    assert wait.post_add_calls == [
        {
            "nxos_reload": [],
            "nxos_preserve": ["SERIAL1"],
            "ready_without_reload": [],
            "skip_greenfield_check": True,
            "poap_rediscovery": False,
        }
    ]
    assert [entry["action"] for entry in ctx.results.metadata] == ["save_credentials", "update_role", "config_save", "deploy_switches"]
    assert ctx.results.path[-2:] == ["/config-save", "/switch-deploy"]
    assert ctx.results.payload[-2:] == [None, {"switchIds": ["SERIAL1"]}]

    failing_wait = RecordingWait(manageable=False)
    with pytest.raises(FailJsonError, match="failed to become manageable"):
        ops.post_add_processing(PostAddProcessingSpec([("SERIAL2", _cfg("192.0.2.11"))], failing_wait, "merged"))

    bad_finalize_ops = SwitchFabricOps(
        _ctx(nd=FakeND()),
        fabric_utils=SimpleNamespace(
            save_config=lambda: raise_switch_operation_error("save failed"),
            deploy_switches=lambda serials: None,
            deploy_config=lambda: None,
        ),
    )
    bad_finalize_ops.ctx.save_config = True
    with pytest.raises(FailJsonError, match="Failed to finalize"):
        bad_finalize_ops.post_add_processing(PostAddProcessingSpec([("SERIAL3", _cfg("192.0.2.12"))], RecordingWait(), "merged"))


def test_post_add_processing_splits_reload_waits_by_platform():
    """Mixed post-add batches keep NX-OS reload detection away from non-NX switches."""
    ctx = _ctx()
    ctx.save_config = True
    ctx.deploy_config = True
    ops = SwitchFabricOps(ctx, fabric_utils=RecordingFinalizeFabricUtils([]))
    wait = RecordingWait()

    ops.post_add_processing(
        PostAddProcessingSpec(
            switch_actions=[
                ("NXOS1", _cfg("192.0.2.10", platform_type="nx-os", preserve_config=False)),
                ("NXOS2", _cfg("192.0.2.11", platform_type="nx-os", preserve_config=True)),
                ("IOSXE1", _cfg("192.0.2.12", platform_type="ios-xe", preserve_config=False)),
                ("IOSXR1", _cfg("192.0.2.13", platform_type="ios-xr", preserve_config=False)),
            ],
            wait_utils=wait,
            context="merged",
            skip_greenfield_check=True,
        )
    )

    assert wait.post_add_calls == [
        {
            "nxos_reload": ["NXOS1"],
            "nxos_preserve": ["NXOS2"],
            "ready_without_reload": ["IOSXE1", "IOSXR1"],
            "skip_greenfield_check": True,
            "poap_rediscovery": False,
        }
    ]
    assert ctx.results.metadata[-1]["action"] == "deploy_switches"
    assert ctx.results.payload[-1] == {"switchIds": ["NXOS1", "NXOS2", "IOSXE1", "IOSXR1"]}


def test_post_add_processing_forces_poap_and_swap_nxos_reload_observation():
    """NX-OS POAP and swap operations require reload observation even with preserve_config=true."""
    poap_cfg = _cfg(
        "192.0.2.20",
        platform_type="nx-os",
        preserve_config=True,
        poap={"serial_number": "POAP1", "hostname": "poap1"},
    )
    swap_cfg = _cfg(
        "192.0.2.21",
        platform_type="nx-os",
        preserve_config=True,
        poap={"serial_number": "NEW1", "hostname": "swap"},
        preprovision={
            "serial_number": "OLD1",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "swap",
            "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
        },
    )
    normal_cfg = _cfg("192.0.2.22", platform_type="nx-os", preserve_config=True)

    wait_sets = SwitchFabricOps._split_post_add_wait_sets(
        [
            ("POAP1", poap_cfg),
            ("NEW1", swap_cfg),
            ("NORMAL1", normal_cfg),
        ]
    )

    assert [serial for serial, _cfg in wait_sets.nxos_reload] == ["POAP1", "NEW1"]
    assert [serial for serial, _cfg in wait_sets.nxos_preserve] == ["NORMAL1"]

    ops = SwitchFabricOps(_ctx(), fabric_utils=RecordingFinalizeFabricUtils([]))
    wait = RecordingWait()
    for context, serial, cfg in (("bootstrap", "POAP1", poap_cfg), ("swap", "NEW1", swap_cfg)):
        ops.post_add_processing(PostAddProcessingSpec([(serial, cfg)], wait, context, skip_greenfield_check=True))
        assert wait.post_add_calls[-1]["poap_rediscovery"] is True
        assert wait.post_add_calls[-1]["nxos_reload"] == [serial]


def test_default_ibgp_preserve_config_keeps_poap_reload_observation():
    """The default iBGP greenfield import still uses reload wait policy for POAP."""
    cfg = _cfg(
        "192.0.2.20",
        platform_type="nx-os",
        poap={"serial_number": "POAP1", "hostname": "poap1"},
    )

    validate_switch_configs_for_fabric_type("FABRIC_IBGP", "vxlanIbgp", [cfg])
    wait_sets = SwitchFabricOps._split_post_add_wait_sets([("POAP1", cfg)])

    assert cfg.preserve_config is False
    assert [serial for serial, _cfg in wait_sets.nxos_reload] == ["POAP1"]
    assert not wait_sets.nxos_preserve


def test_fabric_ops_finalize_honors_switch_and_global_deploy_modes():
    """Finalize chooses save, switch deploy, global deploy, no-target failure, and check-mode correctly."""
    nd = FakeND(data={"RETURN_CODE": 200, "MESSAGE": "OK"})
    fabric_utils = SwitchFabricUtils(nd, "FAB1", ListLogger())
    results = Results()
    ctx = SwitchServiceContext(nd, results, "FAB1", ListLogger(), save_config=True, deploy_config=True, deploy_type="switch")
    SwitchFabricOps(ctx, fabric_utils).finalize(["SERIAL1"])
    assert [(call["path"], call["verb"], call["data"]) for call in nd.calls] == [
        ("/api/v1/manage/fabrics/FAB1/actions/configSave", HttpVerbEnum.POST, None),
        ("/api/v1/manage/fabrics/FAB1/switchActions/deploy", HttpVerbEnum.POST, {"switchIds": ["SERIAL1"]}),
    ]
    assert [entry["action"] for entry in results.metadata] == ["config_save", "deploy_switches"]
    assert results.path == [
        "/api/v1/manage/fabrics/FAB1/actions/configSave",
        "/api/v1/manage/fabrics/FAB1/switchActions/deploy",
    ]
    assert results.verb == ["POST", "POST"]
    assert results.payload == [None, {"switchIds": ["SERIAL1"]}]
    assert results.verbosity_level == [2, 2]
    assert [response["RETURN_CODE"] for response in results.responses] == [200, 200]

    nd.calls.clear()
    results = Results()
    ctx.deploy_type = "global"
    ctx.results = results
    SwitchFabricOps(ctx, fabric_utils).finalize(["SERIAL1"])
    assert [(call["path"], call["verb"], call["data"]) for call in nd.calls] == [
        ("/api/v1/manage/fabrics/FAB1/actions/configSave", HttpVerbEnum.POST, None),
        ("/api/v1/manage/fabrics/FAB1/actions/configDeploy", HttpVerbEnum.POST, None),
    ]
    assert [entry["action"] for entry in results.metadata] == ["config_save", "deploy_config"]
    assert results.path == [
        "/api/v1/manage/fabrics/FAB1/actions/configSave",
        "/api/v1/manage/fabrics/FAB1/actions/configDeploy",
    ]
    assert results.verb == ["POST", "POST"]
    assert results.payload == [None, None]
    assert [response["RETURN_CODE"] for response in results.responses] == [200, 200]

    nd.calls.clear()
    ctx.deploy_type = "switch"
    with pytest.raises(SwitchOperationError, match="Switch-level deploy requested but no serial numbers were resolved"):
        SwitchFabricOps(ctx, fabric_utils).finalize([])
    assert nd.calls == []

    nd.calls.clear()
    ctx.nd.module.check_mode = True
    SwitchFabricOps(ctx, fabric_utils).finalize(["SERIAL1"])
    assert nd.calls == []
    assert results.metadata[-1]["action"] == "config_actions"


def test_resource_initialization_propagates_normalized_actions_to_finalize():
    """A real resource initialization uses normalized action scope for controller requests."""
    nd = FakeND(data=[])
    nd.module.params = {"fabric": "FAB1", "state": "merged", "config": []}
    actions = ConfigActions(save=True, deploy=True, type="global", provided=True)
    results = Results()

    resource = NDSwitchResourceModule(nd, results, logger=ListLogger(), config_actions=actions)

    assert resource.ctx.config_actions is actions
    assert (resource.ctx.save_config, resource.ctx.deploy_config, resource.ctx.deploy_type) == (True, True, "global")
    assert resource._check_mode_config_actions == []
    assert [(call["path"], call["verb"]) for call in nd.calls] == [("/api/v1/manage/fabrics/FAB1/switches", HttpVerbEnum.GET)]

    nd.calls.clear()
    resource.fabric_ops.finalize(["SERIAL1"])
    assert [(call["path"], call["data"]) for call in nd.calls] == [
        ("/api/v1/manage/fabrics/FAB1/actions/configSave", None),
        ("/api/v1/manage/fabrics/FAB1/actions/configDeploy", None),
    ]
    assert [entry["action"] for entry in results.metadata] == ["config_save", "deploy_config"]


def test_resource_finalize_with_deploy_disabled_stages_via_save_only():
    """Normalized deploy false stages accepted switch changes without a deploy request."""
    nd = FakeND(data=[])
    nd.module.params = {"fabric": "FAB1", "state": "merged", "config": []}
    actions = ConfigActions(save=True, deploy=False, type="switch", provided=True)
    results = Results()
    resource = NDSwitchResourceModule(nd, results, logger=ListLogger(), config_actions=actions)

    nd.calls.clear()
    resource.fabric_ops.finalize(["SERIAL1"])

    assert [(call["path"], call["data"]) for call in nd.calls] == [("/api/v1/manage/fabrics/FAB1/actions/configSave", None)]
    assert [entry["action"] for entry in results.metadata] == ["config_save"]


def test_switch_context_uses_switch_scope_when_action_type_is_unset():
    """The legacy context exposes the switch default when normalized type is absent."""
    actions = ConfigActions(save=False, deploy=False, type=None, provided=True)
    context = SwitchServiceContext(FakeND(), Results(), "FAB1", ListLogger(), config_actions=actions)

    assert (context.save_config, context.deploy_config, context.deploy_type) == (False, False, "switch")


def test_idempotent_sync_serials_require_resolved_switch_targets():
    """Idempotent config-sync deploys target resolved serials and fails when targets are missing."""
    resource = NDSwitchResourceModule.__new__(NDSwitchResourceModule)
    nd = FakeND()
    resource.nd = nd
    resource.log = ListLogger()
    resource.ctx = SwitchServiceContext(nd=nd, results=Results(), fabric="FAB1", log=resource.log, save_config=True, deploy_config=True)

    out_of_sync = _sw(
        "192.0.2.10",
        "SERIAL1",
        additionalData={
            "configSyncStatus": "outOfSync",
            "discoveryStatus": "ok",
            "systemMode": "normal",
            "platformType": "nx-os",
        },
    )
    in_sync = _sw(
        "192.0.2.11",
        "SERIAL2",
        additionalData={
            "configSyncStatus": "inSync",
            "discoveryStatus": "ok",
            "systemMode": "normal",
            "platformType": "nx-os",
        },
    )
    plan = _empty_plan(idempotent=[_cfg("192.0.2.10"), _cfg("192.0.2.11")])

    assert resource._idempotent_sync_serials(plan, {sw.fabric_management_ip: sw for sw in (out_of_sync, in_sync)}) == ["SERIAL1"]

    duplicate_plan = _empty_plan(idempotent=[_cfg("192.0.2.10"), _cfg("192.0.2.10")])
    assert resource._idempotent_sync_serials(duplicate_plan, {out_of_sync.fabric_management_ip: out_of_sync}) == ["SERIAL1"]

    resource.ctx.deploy_config = False
    assert resource._idempotent_sync_serials(plan, {out_of_sync.fabric_management_ip: out_of_sync}) == []

    resource.ctx.deploy_config = True
    missing_plan = _empty_plan(idempotent=[_cfg("192.0.2.99")])
    with pytest.raises(FailJsonError, match="no switch IDs were resolved.*192.0.2.99"):
        resource._idempotent_sync_serials(missing_plan, {})


def test_poap_handler_check_mode_noop_and_bootstrap_not_found():
    """POAP handler records check-mode previews and fails when serial is absent from bootstrap."""
    nd = FakeND()
    nd.module.check_mode = True
    ctx = _ctx(nd=nd, results=Results())
    handler = POAPHandler(ctx, RecordingFabricOps(), RecordingWait(), StaticBootstrapCache({}))
    handler.handle([_cfg("192.0.2.10", poap={"serial_number": "POAP1", "hostname": "poap1"})])
    assert ctx.results.metadata[0]["action"] == "poap"
    assert ctx.results.diffs[0]["bootstrap"] == ["192.0.2.10"]

    nd = FakeND()
    handler = POAPHandler(_ctx(nd=nd), RecordingFabricOps(), RecordingWait(), StaticBootstrapCache({}))
    with pytest.raises(FailJsonError, match="not found in bootstrap API"):
        handler.handle([_cfg("192.0.2.10", poap={"serial_number": "POAP1", "hostname": "poap1"})])


def test_poap_handler_builds_and_submits_bootstrap_preprovision_and_swap():
    """POAP workflow submits bootstrap, preprovision, and serial-swap calls."""
    bootstrap = _bootstrap_entry("POAP1")
    ctx = _ctx(results=Results())
    fabric_ops = RecordingFabricOps()
    handler = POAPHandler(ctx, fabric_ops, RecordingWait(), StaticBootstrapCache({"POAP1": bootstrap}))

    handler.handle(
        [
            _cfg(
                "192.0.2.10",
                poap={
                    "serial_number": "POAP1",
                    "hostname": "user-host",
                    "software_image": "nxos64-cs.10.6.4.M.bin",
                },
            )
        ]
    )
    assert ctx.results.metadata[-1]["action"] == "bootstrap"
    assert ctx.results.diffs[-1]["switches"][0]["hostname"] == "user-host"
    assert ctx.results.diffs[-1]["switches"][0]["switchRole"] == "leaf"
    assert ctx.results.diffs[-1]["switches"][0]["softwareImage"] == "nxos64-cs.10.6.4.M.bin"
    assert ctx.results.diffs[-1]["switches"][0]["dhcpBootstrapIp"] == "192.0.2.50"
    assert ctx.results.diffs[-1]["switches"][0]["useCredentialForWrite"] is False
    assert "imagePolicy" not in ctx.results.diffs[-1]["switches"][0]
    assert "reAdd" not in ctx.results.diffs[-1]["switches"][0]
    assert fabric_ops.post_add_calls[-1].context == "bootstrap"

    preprov_cfg = _cfg(
        "192.0.2.20",
        preprovision={
            "serial_number": "PRE1",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "pre1",
            "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
        },
    )
    handler.handle([preprov_cfg])
    assert ctx.results.metadata[-1]["action"] == "preprovision"
    assert ctx.results.diffs[-1]["switches"][0]["serialNumber"] == "PRE1"
    assert ctx.results.diffs[-1]["switches"][0]["softwareVersion"] == "10.3(1)"
    assert ctx.results.diffs[-1]["switches"][0]["useCredentialForWrite"] is False
    assert "softwareImage" not in ctx.results.diffs[-1]["switches"][0]
    assert "imagePolicy" not in ctx.results.diffs[-1]["switches"][0]

    swap_cfg = _cfg(
        "192.0.2.30",
        poap={"serial_number": "NEW1", "hostname": "swap"},
        preprovision={
            "serial_number": "OLD1",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "swap",
            "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
        },
    )
    cache = StaticBootstrapCache({"NEW1": _bootstrap_entry("NEW1")}, {"NEW1": _bootstrap_entry("NEW1", hostname="new-api")})
    swap_handler = POAPHandler(_ctx(results=Results()), RecordingFabricOps(), RecordingWait(), cache)
    swap_handler.handle([swap_cfg], [_sw("192.0.2.30", "OLD1")])
    assert cache.refreshes == 1
    assert [entry["action"] for entry in swap_handler.ctx.results.metadata] == ["swap_serial", "bootstrap"]
    assert "useCredentialForWrite" not in swap_handler.ctx.results.diffs[-1]["switches"][0]


@pytest.mark.parametrize("output_level,verbosity", [("normal", 0), ("normal", 2), ("normal", 3), ("debug", 0)])
def test_poap_handler_records_submitted_request_at_documented_verbosity(output_level, verbosity):
    nd = FakeND()
    ctx = _ctx(nd=nd, results=Results())
    handler = POAPHandler(ctx, RecordingFabricOps(), RecordingWait(), StaticBootstrapCache({"POAP1": _bootstrap_entry("POAP1")}))

    handler.handle([_cfg("192.0.2.10", poap={"serial_number": "POAP1", "hostname": "poap1"})])

    assert len(nd.calls) == 1
    request = nd.calls[0]
    assert request["path"] == "/api/v1/manage/fabrics/FAB1/switchActions/importBootstrap"
    assert request["verb"] == HttpVerbEnum.POST
    effective_verbosity = max(verbosity, 3) if output_level == "debug" else verbosity
    output = NDOutput(output_level).format_with_verbosity(effective_verbosity, results=ctx.results)
    if effective_verbosity < 2:
        assert "api_paths" not in output
        assert "api_verbs" not in output
        assert "api_payload" not in output
    else:
        assert output["api_paths"] == [request["path"]]
        assert output["api_verbs"] == [request["verb"]]
        if effective_verbosity < 3:
            assert "api_payload" not in output
        else:
            assert output["api_payload"] == [mask_password(request["data"])]
            assert output["api_diff"][0]["switches"][0]["password"] == "********"


def test_poap_handler_omits_software_image_when_not_requested():
    """POAP import sends softwareImage only when the playbook selects one."""
    bootstrap = _bootstrap_entry("POAP1")
    ctx = _ctx(results=Results())
    handler = POAPHandler(ctx, RecordingFabricOps(), RecordingWait(), StaticBootstrapCache({"POAP1": bootstrap}))

    handler.handle([_cfg("192.0.2.10", poap={"serial_number": "POAP1", "hostname": "user-host"})])

    assert ctx.results.diffs[-1]["switches"][0]["softwareVersion"] == "10.3(1)"
    assert "softwareImage" not in ctx.results.diffs[-1]["switches"][0]


def test_poap_handler_requires_bootstrap_identity_fields():
    """POAP bootstrap import fails clearly when call-home identity fields are missing."""
    missing_public_key = _bootstrap_entry("POAP1")
    missing_public_key.pop("publicKey")
    nd = FakeND()
    handler = POAPHandler(_ctx(nd=nd), RecordingFabricOps(), RecordingWait(), StaticBootstrapCache({"POAP1": missing_public_key}))
    with pytest.raises(FailJsonError, match="POAP1.*publicKey.*finish calling home"):
        handler.handle([_cfg("192.0.2.10", poap={"serial_number": "POAP1", "hostname": "poap1"})])
    assert nd.calls == []

    lowercase_fingerprint = _bootstrap_entry("POAP2")
    lowercase_fingerprint["fingerprint"] = lowercase_fingerprint.pop("fingerPrint")
    nd = FakeND()
    handler = POAPHandler(_ctx(nd=nd), RecordingFabricOps(), RecordingWait(), StaticBootstrapCache({"POAP2": lowercase_fingerprint}))
    handler.handle([_cfg("192.0.2.20", poap={"serial_number": "POAP2", "hostname": "poap2"})])
    assert len(nd.calls) == 1


def test_poap_swap_validates_old_and_new_serials():
    """Serial swap fails before API calls when inventory/bootstrap prerequisites are missing."""
    swap_cfg = _cfg(
        "192.0.2.30",
        poap={"serial_number": "NEW1", "hostname": "swap"},
        preprovision={
            "serial_number": "OLD1",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "swap",
            "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
        },
    )
    handler = POAPHandler(_ctx(), RecordingFabricOps(), RecordingWait(), StaticBootstrapCache({"NEW1": _bootstrap_entry("NEW1")}))
    with pytest.raises(FailJsonError, match="OLD1.*not found"):
        handler.handle([swap_cfg], [])

    handler = POAPHandler(_ctx(), RecordingFabricOps(), RecordingWait(), StaticBootstrapCache({}))
    with pytest.raises(FailJsonError, match="NEW1.*not found"):
        handler.handle([swap_cfg], [_sw("192.0.2.30", "OLD1")])


def test_rma_handler_check_mode_empty_success_and_prerequisite_failures():
    """RMA handler covers check-mode, no-op, and prerequisite validation failures."""
    nd = FakeND()
    nd.module.check_mode = True
    ctx = _ctx(nd=nd, results=Results())
    handler = RMAHandler(ctx, RecordingFabricOps(), RecordingWait(), StaticBootstrapCache({}))
    handler.handle([_cfg("192.0.2.10", rma=[{"new_serial_number": "NEW1"}])], [])
    assert ctx.results.metadata[0]["action"] == "rma"
    assert ctx.results.diffs[0]["rma_switches"] == ["192.0.2.10"]

    ctx = _ctx(results=Results())
    handler = RMAHandler(ctx, RecordingFabricOps(), RecordingWait(), StaticBootstrapCache({}))
    handler.handle([_cfg("192.0.2.11")], [])
    assert ctx.results.metadata[0]["action"] == "rma"
    assert ctx.results.diffs[0]["sequence_number"] == 1

    handler = RMAHandler(_ctx(), RecordingFabricOps(), RecordingWait(), StaticBootstrapCache({"NEW1": _bootstrap_entry("NEW1")}))
    with pytest.raises(FailJsonError, match="not found in fabric"):
        handler.handle([_cfg("192.0.2.12", rma=[{"new_serial_number": "NEW1"}])], [])

    old_switch = _sw("192.0.2.12", "OLD1", discovery_status="ok", system_mode="maintenance")
    with pytest.raises(FailJsonError, match="expected 'unreachable'"):
        handler.handle([_cfg("192.0.2.12", rma=[{"new_serial_number": "NEW1"}])], [old_switch])

    old_switch = _sw("192.0.2.12", "OLD1", discovery_status="unreachable", system_mode="normal")
    with pytest.raises(FailJsonError, match="expected 'maintenance'"):
        handler.handle([_cfg("192.0.2.12", rma=[{"new_serial_number": "NEW1"}])], [old_switch])


def test_rma_handler_requires_bootstrap_identity_fields():
    """RMA provisioning fails clearly when call-home identity fields are missing."""
    old_switch = _sw("192.0.2.12", "OLD1", discovery_status="unreachable", system_mode="maintenance", hostname="old-host")
    missing_fingerprint = _bootstrap_entry("NEW1")
    missing_fingerprint.pop("fingerPrint")
    nd = FakeND()
    handler = RMAHandler(_ctx(nd=nd), RecordingFabricOps(), RecordingWait(), StaticBootstrapCache({"NEW1": missing_fingerprint}))
    with pytest.raises(FailJsonError, match="NEW1.*fingerPrint.*finish calling home"):
        handler.handle([_cfg("192.0.2.12", rma=[{"new_serial_number": "NEW1"}])], [old_switch])
    assert nd.calls == []


def test_rma_handler_full_success_and_ready_finalize_failures():
    """RMA success submits provision, waits for replacement, saves credentials, and finalizes."""
    old_switch = _sw("192.0.2.12", "OLD1", discovery_status="unreachable", system_mode="maintenance", hostname="old-host")
    cfg = _cfg("192.0.2.12", rma=[{"new_serial_number": "NEW1"}], use_credential_for_write=True)
    fabric_ops = RecordingFabricOps()
    wait = RecordingWait()
    nd = FakeND()
    ctx = _ctx(nd=nd, results=Results())
    bootstrap = _bootstrap_entry("NEW1")
    bootstrap["seedSwitch"] = True
    handler = RMAHandler(ctx, fabric_ops, wait, StaticBootstrapCache({"NEW1": bootstrap}))

    handler.handle([cfg], [old_switch])

    assert ctx.results.metadata[0]["action"] == "rma"
    assert ctx.results.diffs[0]["old_switch_id"] == "OLD1"
    assert ctx.results.diffs[0]["new_switch_id"] == "NEW1"
    assert "oldSwitchId" not in nd.calls[0]["data"]
    assert "imagePolicy" not in nd.calls[0]["data"]
    assert nd.calls[0]["data"]["ip"] == "192.0.2.12"
    assert nd.calls[0]["data"]["dhcpBootstrapIp"] == "192.0.2.50"
    assert nd.calls[0]["data"]["seedSwitch"] is True
    assert nd.calls[0]["data"]["softwareImage"] == "nxos64-cs.10.3.1.F.bin"
    assert nd.calls[0]["data"]["useCredentialForWrite"] is True
    assert wait.rma_calls == [["NEW1"]]
    assert fabric_ops.saved_credentials == [[("NEW1", cfg)]]
    assert fabric_ops.finalized == [["NEW1"]]

    handler = RMAHandler(_ctx(), RecordingFabricOps(), RecordingWait(rma_ready=False), StaticBootstrapCache({"NEW1": _bootstrap_entry("NEW1")}))
    with pytest.raises(FailJsonError, match="failed to become discoverable"):
        handler.handle([cfg], [old_switch])

    handler = RMAHandler(_ctx(), RecordingFabricOps(fail_finalize=True), RecordingWait(), StaticBootstrapCache({"NEW1": _bootstrap_entry("NEW1")}))
    with pytest.raises(FailJsonError, match="Failed to finalize"):
        handler.handle([cfg], [old_switch])


@pytest.mark.parametrize("bootstrap_fields", [{"dhcpBootstrapIp": "", "seedSwitch": False}, {}])
def test_rma_handler_optional_bootstrap_fields(bootstrap_fields):
    """RMA omits absent DHCP addresses and defaults an absent seed flag to false."""
    bootstrap = _bootstrap_entry("NEW1")
    bootstrap.pop("dhcpBootstrapIp")
    bootstrap.pop("seedSwitch")
    bootstrap.update(bootstrap_fields)
    nd = FakeND()
    handler = RMAHandler(_ctx(nd=nd), RecordingFabricOps(), RecordingWait(), StaticBootstrapCache({"NEW1": bootstrap}))

    handler.handle(
        [_cfg("192.0.2.12", rma=[{"new_serial_number": "NEW1"}])],
        [_sw("192.0.2.12", "OLD1", discovery_status="unreachable", system_mode="maintenance")],
    )

    assert "dhcpBootstrapIp" not in nd.calls[0]["data"]
    assert nd.calls[0]["data"]["seedSwitch"] is False
    assert nd.calls[0]["data"]["useCredentialForWrite"] is False


def test_resource_module_check_mode_output_and_deleted_state():
    """Thin resource helpers build check-mode output and deleted-state metadata."""
    resource = NDSwitchResourceModule.__new__(NDSwitchResourceModule)
    nd = FakeND()
    nd.module.check_mode = True
    nd.module.params = {"output_level": "info"}
    existing = [_sw("192.0.2.10", "SERIAL1"), _sw("192.0.2.11", "SERIAL2", role="spine")]
    resource.nd = nd
    resource.module = nd.module
    resource.results = Results()
    resource.log = ListLogger()
    resource.fabric = "FAB1"
    resource.state = "deleted"
    resource.before = NDConfigCollection(model_class=SwitchDataModel, items=existing)
    resource.existing = NDConfigCollection(model_class=SwitchDataModel, items=existing)
    resource.inventory = SimpleNamespace(by_ip=lambda: {sw.fabric_management_ip: sw for sw in existing})
    resource.sent = NDConfigCollection(model_class=SwitchDataModel)
    resource.sent_adds = []
    resource.proposed_cfgs = [_cfg("192.0.2.10", state="deleted")]
    resource._plan = _empty_plan()
    resource.msg = ""
    resource.nd_logs = []

    resource._handle_deleted_state([_cfg("192.0.2.10", state="deleted")])
    assert resource.results.metadata[0]["action"] == "delete"
    assert resource.results.diffs[0]["to_delete"] == ["192.0.2.10"]

    output = resource._build_check_mode_output()
    assert output["changed"] is True
    assert output["diff"] == [{"seed_ip": "192.0.2.10", "role": "leaf", "_action": "deleted", "platform_type": "nx-os"}]
    assert output["after"] == [
        {"seed_ip": "192.0.2.11", "role": "spine", "auth_proto": "MD5", "username": "<username>", "password": "<password>", "platform_type": "nx-os"}
    ]


def test_execute_add_phase_handles_bulk_add_migration_and_wait_processing():
    """The shared add phase groups additions, appends migration switches, and post-processes serials."""
    resource = NDSwitchResourceModule.__new__(NDSwitchResourceModule)
    resource.log = ListLogger()
    resource.wait_utils = RecordingWait()
    resource.fabric_ops = RecordingFabricOps()
    resource.sent_adds = []
    resource.nd_logs = []
    resource._log_operation = lambda operation, identifier: resource.nd_logs.append({"operation": operation, "identifier": identifier})

    cfg_add = _cfg("192.0.2.10", preserve_config=True)
    cfg_migrate = _cfg("192.0.2.11", role="spine", preserve_config=True)
    existing = _sw("192.0.2.11", "MIGRATE", system_mode="migration")
    plan = _empty_plan(migration_mode=[cfg_migrate])
    actions = resource._execute_add_phase(
        AddPhaseSpec(
            add_configs=[cfg_add],
            plan=plan,
            discovered_data={
                "192.0.2.10": {
                    "hostname": "leaf1",
                    "ip": "192.0.2.10",
                    "serialNumber": "ADD1",
                    "model": "N9K-C93180YC-EX",
                    "softwareVersion": "10.3(1)",
                }
            },
            existing_by_ip={"192.0.2.11": existing},
            context="merged",
        )
    )

    assert actions == [("ADD1", cfg_add), ("MIGRATE", cfg_migrate)]
    assert len(resource.fabric_ops.bulk_adds) == 1
    assert resource.fabric_ops.post_add_calls[0].switch_actions == [("ADD1", cfg_add), ("MIGRATE", cfg_migrate)]
    assert resource.fabric_ops.post_add_calls[0].update_roles is True


@pytest.mark.parametrize("failure_mode", ["response", "request", "embedded"])
def test_execute_add_phase_recovers_accepted_credential_group_after_later_failure(failure_mode):
    """A failed later add cannot strand credential completion for an accepted subgroup."""

    class AddController(FakeND):
        """Accept adds unless their write-credential choice matches the failure selector."""

        def __init__(self, fail_use_credential_for_write=None, failure_mode="response"):
            super().__init__()
            self.fail_use_credential_for_write = fail_use_credential_for_write
            self.failure_mode = failure_mode

        def request(self, path=None, *, verb, data=None):
            is_add = path.endswith("/switches") and "/credentials/" not in path
            should_fail = is_add and data.get("useCredentialForWrite") is self.fail_use_credential_for_write
            self._data = {}
            if should_fail and self.failure_mode == "request":
                self._exc = ValueError("transport add rejection")
                try:
                    return super().request(path=path, verb=verb, data=data)
                finally:
                    self._exc = None
            if should_fail and self.failure_mode == "embedded":
                self._data = {"code": 400, "message": "embedded add rejection"}
            self._response_current = {
                "DATA": self._data,
                "MESSAGE": "add rejected" if should_fail else "OK",
                "RETURN_CODE": 500 if should_fail and self.failure_mode == "response" else 200,
            }
            result_failure = should_fail and self.failure_mode == "response"
            self._result_current = {"success": not result_failure, "changed": not result_failure}
            return super().request(path=path, verb=verb, data=data)

    def build_resource(controller):
        context = _ctx(nd=controller, results=Results())
        resource = NDSwitchResourceModule.__new__(NDSwitchResourceModule)
        resource.log = ListLogger()
        resource.ctx = context
        resource.wait_utils = RecordingWait()
        resource.fabric_ops = SwitchFabricOps(context, SimpleNamespace())
        resource.sent_adds = []
        resource.nd_logs = []
        resource._log_operation = lambda operation, identifier: resource.nd_logs.append({"operation": operation, "identifier": identifier})
        return resource, context

    first = _cfg("192.0.2.10", platform_type="nx-os", preserve_config=False, use_credential_for_write=False)
    second = _cfg("192.0.2.11", platform_type="nx-os", preserve_config=False, use_credential_for_write=True)
    discovered = {
        first.seed_ip: {
            "hostname": "leaf1",
            "ip": first.seed_ip,
            "serialNumber": "SERIAL1",
            "model": "N9K-C93180YC-EX",
            "softwareVersion": "10.3(1)",
        },
        second.seed_ip: {
            "hostname": "leaf2",
            "ip": second.seed_ip,
            "serialNumber": "SERIAL2",
            "model": "N9K-C93180YC-EX",
            "softwareVersion": "10.3(1)",
        },
    }
    first_controller = AddController(fail_use_credential_for_write=True, failure_mode=failure_mode)
    first_attempt, first_context = build_resource(first_controller)

    with pytest.raises(FailJsonError, match="add"):
        first_attempt._execute_add_phase(
            AddPhaseSpec(
                add_configs=[first, second],
                plan=_empty_plan(),
                discovered_data=discovered,
                existing_by_ip={},
                context="merged",
            )
        )

    assert [call["path"] for call in first_controller.calls] == [
        "/api/v1/manage/fabrics/FAB1/switches",
        "/api/v1/manage/fabrics/FAB1/switches",
        "/api/v1/manage/credentials/switches",
    ]
    assert first_controller.calls[2]["data"]["switchIds"] == ["SERIAL1"]
    assert first_controller.module.fail_kwargs["changed"] is True
    assert first_controller.module.fail_kwargs["failed"] is True
    assert [entry["action"] for entry in first_controller.module.fail_kwargs["accepted_operations"]] == ["create", "save_credentials"]
    assert first_context.inventory_refresh_needed is True
    assert [cfg.seed_ip for cfg in first_attempt.sent_adds] == [first.seed_ip]

    first_inventory_row = _sw(first.seed_ip, "SERIAL1")
    retry_plan = SwitchDiffEngine.compute_changes([first, second], [first_inventory_row], ListLogger())
    assert retry_plan.idempotent == [first]
    assert retry_plan.to_add == [second]

    retry_controller = AddController()
    retry, _retry_context = build_resource(retry_controller)
    retry._execute_add_phase(
        AddPhaseSpec(
            add_configs=retry_plan.to_add,
            plan=retry_plan,
            discovered_data=discovered,
            existing_by_ip={first.seed_ip: first_inventory_row},
            context="merged",
        )
    )

    assert [call["path"] for call in retry_controller.calls] == [
        "/api/v1/manage/fabrics/FAB1/switches",
        "/api/v1/manage/credentials/switches",
    ]
    assert retry_controller.calls[1]["data"]["switchIds"] == ["SERIAL2"]


def test_manage_state_routes_gathered_deleted_and_required_config_paths():
    """manage_state validates simple states and routes them to their thin handlers."""
    with pytest.raises(FailJsonError, match="must not be provided"):
        _resource(state="gathered", config=[{"seed_ip": "192.0.2.10"}]).manage_state()

    gathered_calls = []
    resource = _resource(state="gathered")
    resource._handle_gathered_state = lambda: gathered_calls.append("gathered")
    resource.manage_state()
    assert gathered_calls == ["gathered"]

    deleted_calls = []
    resource = _resource(state="deleted", config=[{"seed_ip": "192.0.2.10", "role": "leaf"}])
    resource._handle_deleted_state = lambda proposed: deleted_calls.append(proposed)
    resource.manage_state()
    assert len(deleted_calls[0]) == 1
    assert deleted_calls[0][0].seed_ip == "192.0.2.10"

    resource = _resource(state="overridden")
    resource._handle_deleted_state = lambda proposed: deleted_calls.append(proposed)
    resource.manage_state()
    assert deleted_calls[-1] is None

    with pytest.raises(FailJsonError, match="'config' is required"):
        merged = _resource(state="merged")
        merged.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: raise_assertion("fabric lookup should not run before required config check"))
        merged.manage_state()
    with pytest.raises(FailJsonError, match="'config' is required"):
        replaced = _resource(state="replaced")
        replaced.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: raise_assertion("fabric lookup should not run before required config check"))
        replaced.manage_state()


def test_manage_state_blocks_unsupported_fabric_before_destructive_delete_paths():
    """Unsupported fabrics fail closed before delete and override handlers."""
    deleted = _resource(state="deleted", config=[{"seed_ip": "192.0.2.10"}])
    deleted.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: "ipfm")
    deleted._handle_deleted_state = lambda proposed: raise_assertion("deleted handler should not run for unsupported fabric")

    with pytest.raises(FailJsonError, match="Fabric type 'ipfm' is not supported"):
        deleted.manage_state()

    overridden = _resource(state="overridden")
    overridden.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: "ipfm")
    overridden._handle_deleted_state = lambda proposed: raise_assertion("delete-all handler should not run for unsupported fabric")

    with pytest.raises(FailJsonError, match="Fabric type 'ipfm' is not supported"):
        overridden.manage_state()

    non_empty_overridden = _resource(state="overridden", config=[{"seed_ip": "192.0.2.10", "username": "admin", "password": "password"}])
    non_empty_overridden.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: "ipfm")
    non_empty_overridden._handle_overridden_state = lambda plan, discovered: raise_assertion("overridden handler should not run for unsupported fabric")

    with pytest.raises(FailJsonError, match="Fabric type 'ipfm' is not supported"):
        non_empty_overridden.manage_state()

    replaced = _resource(state="replaced", config=[{"seed_ip": "192.0.2.10", "username": "admin", "password": "password"}])
    replaced.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: "ipfm")
    replaced._handle_replaced_state = lambda plan, discovered: raise_assertion("replaced handler should not run for unsupported fabric")

    with pytest.raises(FailJsonError, match="Fabric type 'ipfm' is not supported"):
        replaced.manage_state()


def test_manage_state_enforces_rma_state_constraint_and_unsupported_state():
    """manage_state rejects RMA outside merged and unsupported states after validation."""
    rma_config = [{"seed_ip": "192.0.2.10", "username": "admin", "password": "password", "rma": [{"new_serial_number": "NEW1"}]}]
    with pytest.raises(FailJsonError, match="RMA operations require 'merged' state"):
        _resource(state="replaced", config=rma_config).manage_state()

    resource = _resource(state="unknown", config=[{"seed_ip": "192.0.2.10", "username": "admin", "password": "password"}])
    with pytest.raises(FailJsonError, match="Unsupported state"):
        resource.manage_state()


def test_manage_state_discovers_builds_proposed_and_dispatches_merged():
    """manage_state performs validation, diffing, discovery, proposed build, and merged dispatch."""
    config = [{"seed_ip": "192.0.2.10", "username": "admin", "password": "password", "role": "leaf"}]
    resource = _resource(state="merged", config=config)
    calls = {"discover": [], "build": [], "merged": []}

    def fake_discover(configs):
        calls["discover"].append([cfg.seed_ip for cfg in configs])
        return {
            "192.0.2.10": {
                "ip": "192.0.2.10",
                "serialNumber": "SERIAL1",
                "hostname": "leaf1",
                "role": "leaf",
                "model": "N9K-C93180YC-EX",
                "softwareVersion": "10.3(1)",
            }
        }

    def fake_build(configs, discovered, existing):
        calls["build"].append(([cfg.seed_ip for cfg in configs], sorted(discovered), list(existing)))
        return [_sw("192.0.2.10", "SERIAL1")]

    resource.discovery = SimpleNamespace(discover=fake_discover, build_proposed=fake_build)
    resource._handle_merged_state = lambda plan, discovered: calls["merged"].append((plan, discovered))

    resource.manage_state()

    assert calls["discover"] == [["192.0.2.10"]]
    assert calls["build"][0][0] == ["192.0.2.10"]
    assert calls["build"][0][1] == ["192.0.2.10"]
    assert calls["merged"][0][0].to_add[0].seed_ip == "192.0.2.10"
    assert calls["merged"][0][1]["192.0.2.10"]["serialNumber"] == "SERIAL1"
    assert [sw.switch_id for sw in resource.proposed] == ["SERIAL1"]


def test_manage_state_check_mode_skips_discovery_and_routes_all_mutating_states():
    """Check mode does not discover new switches and dispatches merged/replaced/overridden handlers."""
    config = [{"seed_ip": "192.0.2.10", "username": "admin", "password": "password", "role": "leaf"}]
    for state, handler_name in (("merged", "_handle_merged_state"), ("replaced", "_handle_replaced_state"), ("overridden", "_handle_overridden_state")):
        resource = _resource(state=state, config=config, check_mode=True)
        calls = []

        def discover(_configs):
            raise AssertionError("discovery should be skipped in check mode")

        resource.discovery = SimpleNamespace(discover=discover, build_proposed=lambda configs, discovered, existing: [])
        setattr(resource, handler_name, lambda plan, discovered, state=state: calls.append((state, plan, discovered)))
        resource.manage_state()

        assert calls[0][0] == state
        assert calls[0][1].to_add[0].seed_ip == "192.0.2.10"
        assert calls[0][2] == {}
        assert list(resource.proposed) == []


def test_exit_json_gathered_outputs_existing_inventory_without_requery():
    """exit_json gathered branch converts existing inventory into gathered config output."""
    resource = _resource(state="gathered", existing=[_sw("192.0.2.10", "SERIAL1")], output_level="info")
    resource._handle_gathered_state()
    resource.exit_json()

    final = resource.module.exit_kwargs
    assert final["changed"] is False
    assert final["gathered"][0]["seed_ip"] == "192.0.2.10"
    assert final["gathered"][0]["password"] == "<password>"
    assert final["after"][0]["switch_id"] == "SERIAL1"


def test_exit_json_gathered_allows_read_side_platform_values():
    """gathered output reports inventory platform values that are not supported for onboarding."""
    resource = _resource(
        state="gathered",
        existing=[
            _sw(
                "192.0.2.10",
                "SONIC1",
                additionalData={
                    "discoveryStatus": "ok",
                    "systemMode": "normal",
                    "platformType": "sonic",
                },
            )
        ],
        output_level="info",
    )
    resource._handle_gathered_state()
    resource.exit_json()

    final = resource.module.exit_kwargs
    assert final["changed"] is False
    assert final["gathered"][0]["seed_ip"] == "192.0.2.10"
    assert final["gathered"][0]["platform_type"] == "sonic"
    assert final["gathered"][0]["password"] == "<password>"


@pytest.mark.parametrize("output_level,verbosity", [("normal", 0), ("debug", 0), ("normal", 2), ("normal", 3)])
def test_exit_json_filters_api_details_and_preserves_switch_output(output_level, verbosity):
    resource = _resource(state="merged", check_mode=True, existing=[_sw("192.0.2.10", "SERIAL1")], output_level=output_level)
    resource.module._verbosity = verbosity
    cfg = _cfg("192.0.2.11")
    resource.proposed_cfgs = [cfg]
    resource._plan = _empty_plan(to_add=[cfg])
    for level in (2, 3, 4):
        resource.results.action = "query"
        resource.results.operation_type = OperationType.QUERY
        resource.results.path_current = f"/api/v1/test/{level}"
        resource.results.verb_current = HttpVerbEnum.GET
        resource.results.verbosity_level_current = level
        resource.results.payload_current = {"level": level}
        resource.results.response_current = {"level": level}
        resource.results.result_current = {"success": True, "changed": False}
        resource.results.diff_current = {"level": level}
        resource.results.register_api_call()

    resource.exit_json()

    final = resource.module.exit_kwargs
    assert final["changed"] is True
    assert final["before"][0]["seed_ip"] == "192.0.2.10"
    assert final["after"][1]["seed_ip"] == "192.0.2.11"
    assert final["diff"][0]["_action"] == "added"
    for key in ("path", "verb", "payload", "response", "result", "metadata", "verbosity_level"):
        assert key not in final
    effective_verbosity = max(verbosity, 3) if output_level == "debug" else verbosity
    if effective_verbosity < 2:
        assert not any(key.startswith("api_") for key in final)
    else:
        levels = [level for level in (2, 3, 4) if level <= effective_verbosity]
        assert final["api_paths"] == [f"/api/v1/test/{level}" for level in levels]
        assert len(final["api_verbs"]) == len(levels)
        if effective_verbosity == 2:
            assert "api_payload" not in final
        else:
            assert final["api_payload"] == [{"level": level} for level in levels]
            assert [response["level"] for response in final["api_response"]] == levels
            assert [diff["level"] for diff in final["api_diff"]] == levels
            assert len(final["api_result"]) == len(final["api_metadata"]) == len(levels)


def test_exit_json_check_mode_uses_synthetic_before_after_diff():
    """exit_json check-mode branch delegates to the synthetic check-mode output builder."""
    existing = [_sw("192.0.2.10", "SERIAL1")]
    resource = _resource(state="merged", config=[{"seed_ip": "192.0.2.11", "username": "admin", "password": "password"}], check_mode=True, existing=existing)
    cfg = _cfg("192.0.2.11")
    resource.proposed_cfgs = [cfg]
    resource._plan = _empty_plan(to_add=[cfg])
    resource.exit_json()

    final = resource.module.exit_kwargs
    assert final["changed"] is True
    assert final["before"][0]["seed_ip"] == "192.0.2.10"
    assert final["after"][1]["seed_ip"] == "192.0.2.11"
    assert final["diff"][0]["_action"] == "added"


def test_check_mode_onboarding_controls_match_selected_request_models():
    """Preview only the onboarding controls sent by each selected endpoint."""
    normal = _cfg("192.0.2.20", preserve_config=True, use_credential_for_write=True)
    normal_readd = _cfg(
        "192.0.2.21",
        preserve_config=False,
        use_credential_for_write=True,
        poap={"serial_number": "READD1", "hostname": "readd1"},
    )
    poap = _cfg(
        "192.0.2.22",
        preserve_config=True,
        use_credential_for_write=True,
        poap={"serial_number": "POAP1", "hostname": "poap1"},
    )
    preprovision = _cfg(
        "192.0.2.23",
        preserve_config=True,
        use_credential_for_write=True,
        preprovision={
            "serial_number": "PRE1",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "pre1",
            "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
        },
    )
    swap = _cfg(
        "192.0.2.24",
        preserve_config=True,
        poap={"serial_number": "REAL1", "hostname": "real1"},
        preprovision={
            "serial_number": "OLD1",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "old1",
            "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
        },
    )
    rma = _cfg(
        "192.0.2.25",
        preserve_config=True,
        use_credential_for_write=True,
        rma=[{"new_serial_number": "RMA1"}],
    )
    resource = _resource(check_mode=True)
    resource._plan = _empty_plan(
        to_add=[normal],
        normal_readd=[normal_readd],
        to_bootstrap=[poap],
        to_preprovision=[preprovision],
        to_swap=[swap],
        to_rma=[rma],
    )

    output = resource._build_check_mode_output()
    diff_by_ip = {entry["seed_ip"]: entry for entry in output["diff"]}
    after_by_ip = {entry["seed_ip"]: entry for entry in output["after"]}

    for cfg in (normal, normal_readd):
        assert diff_by_ip[cfg.seed_ip]["preserve_config"] is cfg.preserve_config
        assert after_by_ip[cfg.seed_ip]["preserve_config"] is cfg.preserve_config
    for cfg in (poap, preprovision, swap, rma):
        assert "preserve_config" not in diff_by_ip[cfg.seed_ip]
        assert "preserve_config" not in after_by_ip[cfg.seed_ip]
    for cfg in (normal, normal_readd, poap, preprovision, rma):
        assert diff_by_ip[cfg.seed_ip]["use_credential_for_write"] is True
    assert "use_credential_for_write" not in diff_by_ip[swap.seed_ip]


@pytest.mark.parametrize("fabric_type", ["aimlVxlanIbgp", "aimlVxlanEbgp", "aimlRouted"])
@pytest.mark.parametrize("operation", ["swap", "rma"])
def test_check_mode_identity_replacement_updates_one_existing_row(fabric_type, operation):
    """AI serial swap and RMA previews replace one identity instead of adding inventory."""
    seed_ip = "192.0.2.30"
    old_serial = "OLD1"
    new_serial = "NEW1"
    config = {
        "seed_ip": seed_ip,
        "role": "leaf",
        "username": "admin",
        "password": "password",
    }
    if operation == "swap":
        config.update(
            {
                "poap": {"serial_number": new_serial, "hostname": "leaf-03"},
                "preprovision": {
                    "serial_number": old_serial,
                    "model": "N9K-C93180YC-EX",
                    "version": "10.3(1)",
                    "hostname": "leaf-03",
                    "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
                },
            }
        )
        serial_keys = ("old_serial", "new_serial")
    else:
        config["rma"] = [{"new_serial_number": new_serial}]
        serial_keys = ("old_switch_id", "new_switch_id")

    existing = [_sw(seed_ip, old_serial)]
    resource = _resource(state="merged", config=[config], check_mode=True, existing=existing)
    resource.fabric_details_cache = SimpleNamespace(get_fabric_type=lambda: fabric_type)

    resource.manage_state()
    output = resource._build_check_mode_output()

    assert [entry["seed_ip"] for entry in output["before"]] == [seed_ip]
    assert [entry["seed_ip"] for entry in output["after"]] == [seed_ip]
    assert len(output["diff"]) == 1
    assert output["diff"][0]["_action"] == "updated"
    assert output["diff"][0][serial_keys[0]] == old_serial
    assert output["diff"][0][serial_keys[1]] == new_serial
    assert resource.nd.calls == []
    assert [switch.switch_id for switch in resource.before] == [old_serial]
    assert [switch.switch_id for switch in resource.existing] == [old_serial]


@pytest.mark.parametrize("operation", ["swap", "rma"])
def test_check_mode_identity_replacement_coexists_with_real_addition(operation):
    """Mixed previews retain one replacement row and one genuinely added switch."""
    replacement_ip = "192.0.2.30"
    replacement = _cfg(
        replacement_ip,
        poap={"serial_number": "NEW1", "hostname": "leaf-03"},
        preprovision={
            "serial_number": "OLD1",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "leaf-03",
            "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
        },
    )
    plan_bucket = "to_swap"
    if operation == "rma":
        replacement = _cfg(replacement_ip, rma=[{"new_serial_number": "NEW1"}])
        plan_bucket = "to_rma"
    addition = _cfg("192.0.2.40")
    resource = _resource(check_mode=True, existing=[_sw(replacement_ip, "OLD1")])
    resource._plan = _empty_plan(to_add=[addition], **{plan_bucket: [replacement]})

    output = resource._build_check_mode_output()

    assert [entry["seed_ip"] for entry in output["after"]] == [replacement_ip, addition.seed_ip]
    assert [(entry["seed_ip"], entry["_action"]) for entry in output["diff"]] == [
        (addition.seed_ip, "added"),
        (replacement_ip, "updated"),
    ]


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("operation", ["poap", "preprovision"])
def test_normal_readd_rejects_different_nested_credentials_before_mutation(state, check_mode, operation):
    """A selected normal re-add fails before discovery or deletion when it would change credential source."""
    nested = {"discovery_username": "nested-user", "discovery_password": "nested-password-canary"}
    if operation == "poap":
        operation_config = {
            "poap": {
                "serial_number": "NEW1",
                "hostname": "new1-host",
                **nested,
            }
        }
    else:
        operation_config = {
            "preprovision": {
                "serial_number": "OLD1",
                "model": "N9K-C93180YC-EX",
                "version": "10.3(1)",
                "hostname": "renamed-host",
                "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
                **nested,
            }
        }
    cfg = _cfg(
        "192.0.2.10",
        state=state,
        username="admin",
        password="top-level-password-canary",
        use_credential_for_write=True,
        **operation_config,
    )
    resource = _resource(
        state=state,
        config=[cfg.to_config()],
        check_mode=check_mode,
        existing=[_sw("192.0.2.10", "OLD1", discovery_status="ok")],
    )
    discovery_calls = []
    resource.discovery.discover = lambda configs: discovery_calls.append(configs)

    with pytest.raises(FailJsonError, match="requires a normal re-add") as outcome:
        resource.manage_state()

    assert len(resource._plan.normal_readd) == 1
    assert discovery_calls == []
    assert resource.fabric_ops.deleted == []
    assert resource.nd.calls == []
    assert "top-level-password-canary" not in str(outcome.value)
    assert "nested-password-canary" not in str(outcome.value)


@pytest.mark.parametrize("operation", ["poap", "preprovision"])
@pytest.mark.parametrize("nested_credentials", [None, ("admin", "password")])
def test_normal_readd_accepts_omitted_or_matching_nested_credentials(operation, nested_credentials):
    """The guard leaves existing successful normal re-add credential contracts unchanged."""
    nested = {}
    if nested_credentials is not None:
        nested = {
            "discovery_username": nested_credentials[0],
            "discovery_password": nested_credentials[1],
        }
    if operation == "poap":
        cfg = _cfg(poap={"serial_number": "NEW1", "hostname": "new1-host", **nested})
    else:
        cfg = _cfg(
            preprovision={
                "serial_number": "OLD1",
                "model": "N9K-C93180YC-EX",
                "version": "10.3(1)",
                "hostname": "renamed-host",
                "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
                **nested,
            }
        )
    resource = _resource()

    resource._validate_normal_readd_credentials(_empty_plan(normal_readd=[cfg]))

    assert resource.module.fail_kwargs is None


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
def test_check_mode_matching_placeholder_reports_orphan_removal_only_for_overridden(state):
    """A targeted placeholder replay must preserve unrelated inventory in its forecast."""
    cfg = _cfg(
        "192.0.2.10",
        state=state,
        preprovision={
            "serial_number": "PRE1",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "pre1-host",
            "config_data": {
                "models": ["N9K-C93180YC-EX"],
                "gateway": "192.0.2.1/24",
                "breakout": "interface breakout module 1 port 50 map 25g-4x",
            },
        },
    )
    existing = [_sw("192.0.2.10", "PRE1", discovery_status="unreachable"), _sw("192.0.2.11", "OTHER1")]
    resource = _resource(state=state, config=[cfg.to_config()], check_mode=True, existing=existing)

    resource.manage_state()
    resource.exit_json()

    final = resource.module.exit_kwargs
    assert len(resource._plan.idempotent) == 1
    assert resource._plan.to_delete == [existing[1]]
    assert resource._plan.to_delete_existing == []
    assert resource._plan.to_preprovision == []
    assert resource.nd.calls == []
    if state == "overridden":
        assert final["changed"] is True
        assert [(row["seed_ip"], row["_action"]) for row in final["diff"]] == [("192.0.2.11", "deleted")]
        assert [row["seed_ip"] for row in final["after"]] == ["192.0.2.10"]
    else:
        assert final["changed"] is False
        assert final["diff"] == []
        assert final["after"] == final["before"]


def test_check_mode_replaced_placeholder_mismatch_still_reports_targeted_delete_and_readd():
    """Suppressing orphan forecasts must retain a real targeted replacement."""
    cfg = _cfg(
        "192.0.2.10",
        state="replaced",
        preprovision={
            "serial_number": "PRE1",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "renamed-pre1",
            "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
        },
    )
    existing = [_sw("192.0.2.10", "PRE1", discovery_status="unreachable"), _sw("192.0.2.11", "OTHER1")]
    resource = _resource(state="replaced", config=[cfg.to_config()], check_mode=True, existing=existing)

    resource.manage_state()
    resource.exit_json()

    final = resource.module.exit_kwargs
    assert resource._plan.to_delete_existing == [existing[0]]
    assert len(resource._plan.to_preprovision) == 1
    assert final["changed"] is True
    assert [(row["seed_ip"], row["_action"]) for row in final["diff"]] == [
        ("192.0.2.10", "deleted"),
        ("192.0.2.10", "added"),
    ]
    assert {row["seed_ip"] for row in final["after"]} == {"192.0.2.10", "192.0.2.11"}
    assert resource.nd.calls == []


@pytest.mark.parametrize("targeted", [False, True])
def test_check_mode_deleted_output_preserves_explicit_plan_and_no_config_scopes(targeted):
    """Keep existing deleted-state output behavior while narrowing orphan reporting."""
    existing = [_sw("192.0.2.10", "SERIAL1"), _sw("192.0.2.11", "SERIAL2")]
    resource = _resource(state="deleted", check_mode=True, existing=existing)
    if targeted:
        resource._plan = _empty_plan(to_delete=existing)
        resource.proposed_cfgs = [_cfg("192.0.2.10", state="deleted")]

    output = resource._build_check_mode_output()

    assert output["changed"] is True
    assert [row["seed_ip"] for row in output["diff"]] == (["192.0.2.10"] if targeted else ["192.0.2.10", "192.0.2.11"])
    assert [row["seed_ip"] for row in output["after"]] == (["192.0.2.11"] if targeted else [])
    assert resource.nd.calls == []


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
@pytest.mark.parametrize("deploy_type", ["switch", "global"])
def test_check_mode_idempotent_out_of_sync_switch_reports_changed_for_config_actions(state, deploy_type):
    """Check mode reports the actual switch or fabric-wide deployment scope."""
    existing = [
        _sw(
            "192.0.2.10",
            "SERIAL1",
            additionalData={
                "configSyncStatus": "outOfSync",
                "discoveryStatus": "ok",
                "systemMode": "normal",
                "platformType": "nx-os",
            },
        )
    ]
    cfg = _cfg("192.0.2.10")
    resource = _resource(
        state=state,
        config=[{"seed_ip": "192.0.2.10", "username": "admin", "password": "password", "role": "leaf"}],
        check_mode=True,
        existing=existing,
    )
    resource.ctx.save_config = True
    resource.ctx.deploy_config = True
    resource.ctx.deploy_type = deploy_type
    resource.proposed_cfgs = [cfg]
    resource._plan = _empty_plan(idempotent=[cfg])

    getattr(resource, f"_handle_{state}_state")(resource._plan, {})
    resource.exit_json()

    final = resource.module.exit_kwargs
    assert final["changed"] is True
    expected_action = {"_action": "config_actions", "save": True, "deploy": True, "deploy_type": deploy_type}
    if deploy_type == "switch":
        expected_action["serial_numbers"] = ["SERIAL1"]
    assert final["diff"] == [expected_action]
    assert resource.results.diffs[0]["save_deploy_required"] is True
    if deploy_type == "switch":
        assert resource.results.diffs[0]["save_deploy_serial_numbers"] == ["SERIAL1"]
    else:
        assert "save_deploy_serial_numbers" not in resource.results.diffs[0]


@pytest.mark.parametrize(
    ("state", "handler_name", "add_bucket"),
    [
        ("merged", "_handle_merged_state", "to_add"),
        ("overridden", "_handle_overridden_state", "to_update"),
        ("replaced", "_handle_replaced_state", "to_update"),
    ],
)
def test_check_mode_does_not_preview_idempotent_deploy_when_add_phase_will_finalize(state, handler_name, add_bucket):
    """A mixed plan does not preview an idempotent-only finalize path that normal mode skips."""
    existing = [
        _sw(
            "192.0.2.10",
            "SERIAL1",
            additionalData={
                "configSyncStatus": "outOfSync",
                "discoveryStatus": "ok",
                "systemMode": "normal",
                "platformType": "nx-os",
            },
        )
    ]
    idempotent_cfg = _cfg("192.0.2.10")
    add_cfg = _cfg("192.0.2.11")
    resource = _resource(
        state=state,
        config=[
            {"seed_ip": "192.0.2.10", "username": "admin", "password": "password", "role": "leaf"},
            {"seed_ip": "192.0.2.11", "username": "admin", "password": "password", "role": "leaf"},
        ],
        check_mode=True,
        existing=existing,
    )
    resource.ctx.save_config = True
    resource.ctx.deploy_config = True
    resource.ctx.deploy_type = "switch"
    plan = _empty_plan(idempotent=[idempotent_cfg], **{add_bucket: [add_cfg]})

    getattr(resource, handler_name)(plan, {})

    assert resource.results.diffs[0]["save_deploy_required"] is True
    assert "save_deploy_serial_numbers" not in resource.results.diffs[0]
    assert resource._check_mode_config_actions == []


def test_resource_init_uses_cached_fabric_context(monkeypatch):
    """Initial inventory loading uses the newly constructed fabric context."""
    nd = FakeND()
    nd.module.params = {
        "config": {},
        "fabric": "FAB1",
        "state": "merged",
        "output_level": "normal",
    }
    nd.get_rest_send = Mock(return_value=nd.rest_send)
    fabric_context = SimpleNamespace(switches=[])
    fabric_context_factory = Mock(return_value=fabric_context)
    module_path = "ansible_collections.cisco.nd.plugins.module_utils.manage_switches.nd_switch_resources."
    monkeypatch.setattr(f"{module_path}FabricContext", fabric_context_factory)

    for dependency in (
        "FabricDetailsCache",
        "SwitchFabricUtils",
        "SwitchWaitUtils",
        "BootstrapCache",
        "SwitchDiscoveryService",
        "SwitchFabricOps",
        "POAPHandler",
        "RMAHandler",
    ):
        monkeypatch.setattr(f"{module_path}{dependency}", Mock(return_value=SimpleNamespace()))

    resource = NDSwitchResourceModule(nd, Results(), logger=ListLogger())

    fabric_context_factory.assert_called_once_with(nd.rest_send, "FAB1")
    nd.get_rest_send.assert_called_once_with()
    assert resource.fabric_context is fabric_context
    assert resource.inventory.collection == resource.existing


def test_exit_json_normal_requeries_dirty_inventory_and_builds_delete_add_diff(monkeypatch):
    """exit_json normal branch re-queries mutated runs and combines delete/add diffs."""
    before = [_sw("192.0.2.10", "SERIAL1")]
    after = [_sw("192.0.2.11", "SERIAL2")]
    resource = _resource(state="merged", existing=before, output_level="info")
    resource.sent.add(before[0])
    resource.sent_adds.append(_cfg("192.0.2.11"))
    resource.proposed_cfgs = [_cfg("192.0.2.11")]
    resource.results.action = "create"
    resource.results.operation_type = OperationType.CREATE
    resource.results.response_current = {"MESSAGE": "created"}
    resource.results.result_current = {"success": True, "changed": True}
    resource.results.diff_current = {"created": ["SERIAL2"]}
    resource.results.register_api_call()
    resource.ctx.mark_inventory_refresh_needed()

    requery_calls = []

    def fake_from_context(fabric_context, model_class):  # pylint: disable=unused-argument
        requery_calls.append(resource.fabric)
        return SimpleNamespace(collection=NDConfigCollection(model_class=SwitchDataModel, items=after))

    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.manage_switches.nd_switch_resources.FabricSwitchInventory.from_context",
        fake_from_context,
    )

    resource.exit_json()

    final = resource.module.exit_kwargs
    assert requery_calls == ["FAB1"]
    assert final["changed"] is True
    assert final["before"][0]["seed_ip"] == "192.0.2.10"
    assert final["after"][0]["seed_ip"] == "192.0.2.11"
    assert [entry["_action"] for entry in final["diff"]] == ["deleted", "added"]
    assert final["proposed"][0]["seed_ip"] == "192.0.2.11"


@pytest.mark.parametrize("output_level,verbosity", [("normal", 0), ("normal", 2), ("normal", 3), ("debug", 0)])
def test_exit_json_reports_post_mutation_inventory_refresh_failure(monkeypatch, output_level, verbosity):
    """A failed refresh preserves changes while respecting API output verbosity and masking."""
    resource = _resource(state="merged", existing=[_sw("192.0.2.10", "SERIAL1")], output_level=output_level)
    resource.module._verbosity = verbosity
    discovery_data = {"switches": [{"ip": "192.0.2.11", "serialNumber": "SERIAL2", "status": "ok"}]}
    resource.nd._response_current = {"DATA": discovery_data, "RETURN_CODE": 200}
    SwitchDiscoveryService(resource.ctx).bulk_discover(
        DiscoveryBatchSpec(switches=[_cfg("192.0.2.11")], username="admin", password="discovery-secret", auth_proto="MD5", platform_type="nx-os")
    )
    resource.nd._response_current = {"DATA": {}, "MESSAGE": "created", "RETURN_CODE": 200}
    resource.ctx.api_call(
        ApiCallSpec(
            endpoint=SimpleNamespace(path="/api/add", verb="POST"),
            payload={"serialNumber": "SERIAL2", "password": "mutation-secret"},
            action="create",
            op_type=OperationType.CREATE,
        )
    )
    calls = []

    def fail_refresh(*, refresh=False):
        calls.append(refresh)
        raise RuntimeError("controller unavailable")

    monkeypatch.setattr(resource, "_load_fabric_switch_inventory", fail_refresh)

    with pytest.raises(FailJsonError, match="Failed to query fabric 'FAB1' inventory during finalization: controller unavailable"):
        resource.exit_json()

    assert calls == [True]
    final = resource.module.fail_kwargs
    assert final["msg"] == "Failed to query fabric 'FAB1' inventory during finalization: controller unavailable"
    assert final["failed"] is True
    assert final["changed"] is True
    assert final["after_status"] == "unknown"
    assert "after" not in final
    assert final["diff"][0]["password"] == "********"
    assert final["diff"][1]["serialNumber"] == "SERIAL2"
    assert final["diff"][1]["password"] == "********"
    assert "discovery-secret" not in str(final)
    assert "mutation-secret" not in str(final)
    for key in ("path", "verb", "payload", "response", "result", "metadata", "verbosity_level"):
        assert key not in final
    effective_verbosity = max(verbosity, 3) if output_level == "debug" else verbosity
    if effective_verbosity < 2:
        assert not any(key.startswith("api_") for key in final)
    elif effective_verbosity == 2:
        assert final["api_paths"] == ["/api/add"]
        assert "api_response" not in final
    else:
        assert final["api_response"][-1]["MESSAGE"] == "created"
        assert final["api_result"][-1]["success"] is True
        assert final["api_result"][-1]["changed"] is True
        assert final["api_payload"][-1] == {"serialNumber": "SERIAL2", "password": "********"}
        assert final["api_diff"][-1] == final["diff"][-1]
    assert resource.module.exit_kwargs is None
    assert any(level == "error" and "during finalization" in args[0] for level, args in resource.log.messages)


def test_exit_json_normal_reuses_inventory_when_no_mutation(monkeypatch):
    """Successful no-op runs reuse the initial inventory snapshot."""
    before = [_sw("192.0.2.10", "SERIAL1")]
    resource = _resource(state="merged", existing=before, output_level="info")

    fail_from_context = Mock(side_effect=AssertionError("clean runs should not re-query inventory"))

    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.manage_switches.nd_switch_resources.FabricSwitchInventory.from_context",
        fail_from_context,
    )

    resource.exit_json()

    final = resource.module.exit_kwargs
    assert final["changed"] is False
    assert final["before"][0]["seed_ip"] == "192.0.2.10"
    assert final["after"][0]["seed_ip"] == "192.0.2.10"
    fail_from_context.assert_not_called()


def test_exit_json_failed_results_skip_requery_and_fail_json(monkeypatch):
    """Failed aggregated results are returned through fail_json and do not re-query inventory."""
    resource = _resource(state="merged", existing=[_sw("192.0.2.10", "SERIAL1")])
    resource.results.action = "create"
    resource.results.operation_type = OperationType.CREATE
    resource.results.response_current = {"MESSAGE": "bad"}
    resource.results.result_current = {"success": False, "changed": False}
    resource.results.diff_current = {"attempted": True}
    resource.results.register_api_call()

    fail_from_context = Mock(side_effect=AssertionError("failed runs should not re-query inventory"))

    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.manage_switches.nd_switch_resources.FabricSwitchInventory.from_context",
        fail_from_context,
    )

    with pytest.raises(FailJsonError):
        resource.exit_json()

    fail_from_context.assert_not_called()


def test_utils_payload_masking_and_payload_builders_do_not_mutate_input():
    """Payload helpers build simple payloads and mask credentials on a deep copy."""
    payload = {
        "password": "top-secret",
        "switches": [
            {"serialNumber": "SERIAL1", "password": "switch-secret", "credentials": {"discoveryPassword": "discovery-secret"}},
            {"serialNumber": "SERIAL2"},
        ],
    }

    masked = mask_password(payload)

    assert masked["password"] == "********"
    assert masked["switches"][0]["password"] == "********"
    assert masked["switches"][0]["credentials"]["discoveryPassword"] == "********"
    assert payload["password"] == "top-secret"
    assert payload["switches"][0]["password"] == "switch-secret"
    assert payload["switches"][0]["credentials"]["discoveryPassword"] == "discovery-secret"

    utils = PayloadUtils()
    assert utils.build_credentials_payload(["SERIAL1"], "admin", "password") == {
        "switchIds": ["SERIAL1"],
        "username": "admin",
        "password": "password",
    }
    assert utils.build_switch_ids_payload(["SERIAL1", "SERIAL2"]) == {"switchIds": ["SERIAL1", "SERIAL2"]}


def test_utils_switch_field_operation_type_and_credential_grouping():
    """Switch helpers read dict/model values, classify operation type, and group credentials."""
    assert get_switch_field({"switchRole": "leaf"}, ["switch_role"]) == "leaf"
    assert get_switch_field(SimpleNamespace(role="spine"), ["role"]) == "spine"
    assert get_switch_field({"role": None}, ["role", "missing"]) is None

    assert determine_operation_type(_cfg("192.0.2.10")) == "normal"
    assert determine_operation_type({"poap": {"serial_number": "POAP1"}}) == "poap"
    assert determine_operation_type({"oldSerial": "OLD1"}) == "rma"
    assert determine_operation_type({}) == "normal"

    cfgs = [
        _cfg("192.0.2.10", username="admin", password="same", preserve_config=False),
        _cfg("192.0.2.11", username="admin", password="same", preserve_config=False),
        _cfg("192.0.2.12", username="admin", password="different", preserve_config=False),
        _cfg("192.0.2.13", username="admin", password="same", preserve_config=True),
    ]
    groups = group_switches_by_credentials(cfgs, ListLogger())

    assert sorted(len(group) for group in groups.values()) == [1, 1, 2]
    assert sum(len(group) for group in groups.values()) == 4

    split_cfg = _cfg("192.0.2.14", username="admin", password="same", preserve_config=False, use_credential_for_write=True)
    discovery_groups = group_switches_by_credentials([cfgs[0], split_cfg], ListLogger())
    assert sorted(len(group) for group in discovery_groups.values()) == [2]
    split_groups = group_switches_by_add_credentials(
        [cfgs[0], split_cfg],
        ListLogger(),
    )
    assert sorted(len(group) for group in split_groups.values()) == [1, 1]


def test_utils_bootstrap_query_index_and_poap_data_block():
    """Bootstrap helpers normalize API response shapes and build serial/data indexes."""
    log = ListLogger()
    nd = FakeND(data={"switches": [{"serialNumber": "SERIAL1"}]})
    assert query_bootstrap_switches(nd, "FAB1", log) == [{"serialNumber": "SERIAL1"}]
    path, query = nd.calls[0]["path"].split("?", 1)
    assert path.endswith("/bootstrap")
    assert set(query.split("&")) == {"max=500", "offset=0"}

    nd = FakeND(data=[{"serialNumber": "SERIAL2"}])
    assert query_bootstrap_switches(nd, "FAB1", log) == [{"serialNumber": "SERIAL2"}]

    nd = FakeND(data="unexpected")
    with pytest.raises(SwitchOperationError, match="switches list"):
        query_bootstrap_switches(nd, "FAB1", log)

    failing_nd = FakeND(exc=ValueError("boom"))
    with pytest.raises(SwitchOperationError, match="Failed to query bootstrap switches"):
        query_bootstrap_switches(failing_nd, "FAB1", log)

    index = build_bootstrap_index([{"serialNumber": "SERIAL1"}, {"serial_number": "SERIAL2"}, {"hostname": "missing-serial"}])
    assert index["SERIAL1"]["serialNumber"] == "SERIAL1"
    assert index["SERIAL2"]["serial_number"] == "SERIAL2"
    assert index[""]["hostname"] == "missing-serial"

    preprov = _cfg(
        "192.0.2.20",
        preprovision={
            "serial_number": "PRE1",
            "model": "N9K-C93180YC-EX",
            "version": "10.3(1)",
            "hostname": "pre1",
            "config_data": {"models": ["N9K-C93180YC-EX"], "gateway": "192.0.2.1/24"},
        },
    ).preprovision
    assert build_poap_data_block(preprov) == {"gatewayIpMask": "192.0.2.1/24", "models": ["N9K-C93180YC-EX"]}
    assert build_poap_data_block(SimpleNamespace(config_data=None)) is None


def test_switch_wait_utils_filters_statuses_and_fetch_helpers():
    """Wait utility pure filters and API helpers handle present/empty/error data."""
    switch_data = [
        {"serialNumber": "SERIAL1", "additionalData": {"systemMode": "migration", "discoveryStatus": "ok"}},
        {"serialNumber": "SERIAL2", "additionalData": {"systemMode": "normal", "discoveryStatus": "unreachable"}},
    ]

    assert SwitchWaitUtils._filter_by_system_mode(["SERIAL1", "SERIAL2", "MISSING"], switch_data, "migration", True) == ["SERIAL1", "MISSING"]
    assert SwitchWaitUtils._filter_by_system_mode(["SERIAL1", "SERIAL2"], switch_data, "normal", False) == ["SERIAL1"]
    assert SwitchWaitUtils._filter_by_discovery_status(["SERIAL1", "SERIAL2", "MISSING"], switch_data, "ok") == ["SERIAL2", "MISSING"]

    nd = FakeND(data={"switches": switch_data})
    wait = SwitchWaitUtils(SimpleNamespace(nd=nd), "FAB1", ListLogger(), max_attempts=1, wait_interval=1, fabric_details_cache=SimpleNamespace())
    assert wait._fetch_switch_data() == switch_data

    empty_nd = FakeND(data={"switches": []})
    wait = SwitchWaitUtils(SimpleNamespace(nd=empty_nd), "FAB1", ListLogger(), max_attempts=1, wait_interval=1, fabric_details_cache=SimpleNamespace())
    assert wait._fetch_switch_data() == []

    missing_switches_nd = FakeND(data={})
    wait = SwitchWaitUtils(
        SimpleNamespace(nd=missing_switches_nd), "FAB1", ListLogger(), max_attempts=1, wait_interval=1, fabric_details_cache=SimpleNamespace()
    )
    assert wait._fetch_switch_data() == []

    failing_nd = FakeND(exc=ValueError("down"))
    wait = SwitchWaitUtils(SimpleNamespace(nd=failing_nd), "FAB1", ListLogger(), max_attempts=1, wait_interval=1, fabric_details_cache=SimpleNamespace())
    assert wait._fetch_switch_data() is None

    nd = FakeND(data={"ok": True})
    wait = SwitchWaitUtils(SimpleNamespace(nd=nd), "FAB1", ListLogger(), max_attempts=1, wait_interval=1, fabric_details_cache=SimpleNamespace())
    wait._trigger_rediscovery(["SERIAL1"])
    assert nd.calls[0]["data"] == {"switchIds": ["SERIAL1"]}
    wait._trigger_rediscovery([])
    assert len(nd.calls) == 1

    nd = FakeND(data={"switches": [{"ip": "192.0.2.10", "status": "ok"}, {"ipaddr": "192.0.2.11", "status": "manageable"}]})
    wait = SwitchWaitUtils(SimpleNamespace(nd=nd), "FAB1", ListLogger(), max_attempts=1, wait_interval=1, fabric_details_cache=SimpleNamespace())
    assert wait._get_discovery_status("192.0.2.10")["status"] == "ok"
    assert wait._get_discovery_status("192.0.2.11")["status"] == "manageable"
    assert wait._get_discovery_status("192.0.2.12") is None


def test_switch_wait_utils_public_wait_shortcuts_and_polling(monkeypatch):
    """Public wait methods honor greenfield/POAP shortcuts and polling outcomes."""
    sleep_calls = []
    monkeypatch.setattr("ansible_collections.cisco.nd.plugins.module_utils.manage_switches.utils.time.sleep", lambda seconds: sleep_calls.append(seconds))

    fabric_utils = SimpleNamespace(is_greenfield_debug_enabled=lambda: True)
    wait = SwitchWaitUtils(SimpleNamespace(nd=FakeND()), "FAB1", ListLogger(), max_attempts=1, wait_interval=1, fabric_details_cache=fabric_utils)
    wait._wait_for_system_mode = lambda serials: True
    wait._wait_for_discovery_state = lambda serials, state: raise_assertion("discovery should be skipped")
    assert wait.wait_for_switch_manageable(["SERIAL1"]) is True
    assert wait._is_greenfield_debug_enabled() is True

    states_seen = []
    wait = SwitchWaitUtils(SimpleNamespace(nd=FakeND()), "FAB1", ListLogger(), max_attempts=1, wait_interval=1, fabric_details_cache=SimpleNamespace())
    wait._wait_for_system_mode = lambda serials: True
    wait._wait_for_discovery_state = lambda serials, state: states_seen.append(state) or True
    assert wait.wait_for_switch_manageable(["SERIAL1"], skip_greenfield_check=True) is True
    assert states_seen == ["unreachable", "ok"]

    wait = SwitchWaitUtils(SimpleNamespace(nd=FakeND()), "FAB1", ListLogger(), max_attempts=2, wait_interval=1, fabric_details_cache=SimpleNamespace())
    wait._fetch_switch_data = lambda: [{"serialNumber": "SERIAL1", "additionalData": {"systemMode": "normal", "discoveryStatus": "ok"}}]
    assert wait._wait_for_switches_in_fabric(["SERIAL1"]) is True
    assert wait._wait_for_discovery_state(["SERIAL1"], "ok") is True
    assert wait._poll_system_mode(["SERIAL1"], "normal", expect_match=False) == []

    wait = SwitchWaitUtils(SimpleNamespace(nd=FakeND()), "FAB1", ListLogger(), max_attempts=1, wait_interval=1, fabric_details_cache=SimpleNamespace())
    wait._fetch_switch_data = lambda: [{"serialNumber": "OTHER", "additionalData": {"systemMode": "migration", "discoveryStatus": "unreachable"}}]
    assert wait._wait_for_switches_in_fabric(["SERIAL1"]) is False
    assert wait._wait_for_discovery_state(["SERIAL1"], "ok") is False
    assert wait._poll_system_mode(["SERIAL1"], "normal", expect_match=False) is None


def test_switch_wait_utils_combined_post_add_wait(monkeypatch):
    """Combined post-add wait polls once per attempt across mixed platform policies."""
    monkeypatch.setattr("ansible_collections.cisco.nd.plugins.module_utils.manage_switches.utils.time.sleep", lambda _seconds: None)
    rediscovered = []
    wait = SwitchWaitUtils(SimpleNamespace(nd=FakeND()), "FAB1", ListLogger(), max_attempts=3, wait_interval=1, fabric_details_cache=SimpleNamespace())
    responses = iter(
        [
            [
                {"serialNumber": "NXOS1", "additionalData": {"systemMode": "normal", "discoveryStatus": "ok"}},
                {"serialNumber": "NXOS2", "additionalData": {"systemMode": "normal", "discoveryStatus": "ok"}},
                {"serialNumber": "IOSXE1", "additionalData": {"systemMode": "notApplicable", "discoveryStatus": "ok"}},
                {"serialNumber": "IOSXR1", "additionalData": {"systemMode": "waiting", "discoveryStatus": "discovering"}},
            ],
            [
                {"serialNumber": "NXOS1", "additionalData": {"systemMode": "normal", "discoveryStatus": "unreachable"}},
                {"serialNumber": "NXOS2", "additionalData": {"systemMode": "normal", "discoveryStatus": "ok"}},
                {"serialNumber": "IOSXE1", "additionalData": {"systemMode": "notApplicable", "discoveryStatus": "ok"}},
                {"serialNumber": "IOSXR1", "additionalData": {"systemMode": "normal", "discoveryStatus": "ok"}},
            ],
            [
                {"serialNumber": "NXOS1", "additionalData": {"systemMode": "normal", "discoveryStatus": "ok"}},
                {"serialNumber": "NXOS2", "additionalData": {"systemMode": "normal", "discoveryStatus": "ok"}},
                {"serialNumber": "IOSXE1", "additionalData": {"systemMode": "notApplicable", "discoveryStatus": "ok"}},
                {"serialNumber": "IOSXR1", "additionalData": {"systemMode": "normal", "discoveryStatus": "ok"}},
            ],
        ]
    )
    wait._fetch_switch_data = lambda: next(responses)
    wait._trigger_rediscovery = lambda serials: rediscovered.append(list(serials)) if serials else None

    assert (
        wait.wait_for_post_add_switches(
            nxos_reload=["NXOS1"],
            nxos_preserve=["NXOS2"],
            ready_without_reload=["IOSXE1", "IOSXR1"],
            skip_greenfield_check=True,
        )
        is True
    )
    assert rediscovered == [["NXOS1", "IOSXR1"]]

    wait = SwitchWaitUtils(SimpleNamespace(nd=FakeND()), "FAB1", ListLogger(), max_attempts=1, wait_interval=1, fabric_details_cache=SimpleNamespace())
    wait._fetch_switch_data = lambda: []
    wait._trigger_rediscovery = lambda serials: None
    assert wait.wait_for_post_add_switches(nxos_reload=[], nxos_preserve=[], ready_without_reload=["SERIAL1"]) is False


def test_poap_post_add_wait_rediscovery_targets_real_serial_and_requires_fresh_ok(monkeypatch):
    """An early ok and the rediscovery response are not proof of a completed reboot."""
    elapsed = [0.0]
    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.manage_switches.utils.time",
        SimpleNamespace(monotonic=lambda: elapsed[0], sleep=lambda seconds: elapsed.__setitem__(0, elapsed[0] + seconds)),
    )
    nd = FakeND()
    wait = SwitchWaitUtils(SimpleNamespace(nd=nd), "FAB1", ListLogger(), max_attempts=14, fabric_details_cache=SimpleNamespace())

    def inventory():
        status = {0: "ok", 385: "rediscovering", 455: "ok"}.get(elapsed[0], "unreachable")
        return [
            {"serialNumber": "REAL1", "additionalData": {"systemMode": "normal", "discoveryStatus": status}},
            {"serialNumber": "PLACEHOLDER", "additionalData": {"systemMode": "normal", "discoveryStatus": "unreachable"}},
        ]

    wait._fetch_switch_data = inventory
    request = nd.request
    request_times = []

    def record_request(*args, **kwargs):
        request_times.append(elapsed[0])
        return request(*args, **kwargs)

    nd.request = record_request

    assert wait.wait_for_post_add_switches(nxos_reload=["REAL1"], nxos_preserve=[], ready_without_reload=[], skip_greenfield_check=True, poap_rediscovery=True)
    assert elapsed[0] == 455
    assert request_times == [350]
    assert nd.calls[0]["path"] == "/api/v1/manage/fabrics/FAB1/switchActions/rediscover"
    assert nd.calls[0]["data"] == {"switchIds": ["REAL1"]}


@pytest.mark.parametrize("poap_rediscovery,expected_attempts", [(True, [315, 525, 735]), (False, [])])
def test_post_add_wait_limits_rediscovery_while_unreachable(monkeypatch, poap_rediscovery, expected_attempts):
    """Only a POAP wait retries a switch stuck unreachable, then honors the original timeout."""
    elapsed = [0.0]
    monkeypatch.setattr(
        "ansible_collections.cisco.nd.plugins.module_utils.manage_switches.utils.time",
        SimpleNamespace(monotonic=lambda: elapsed[0], sleep=lambda seconds: elapsed.__setitem__(0, elapsed[0] + seconds)),
    )
    wait = SwitchWaitUtils(SimpleNamespace(nd=FakeND()), "FAB1", ListLogger(), max_attempts=30, fabric_details_cache=SimpleNamespace())
    wait._fetch_switch_data = lambda: [{"serialNumber": "REAL1", "additionalData": {"systemMode": "normal", "discoveryStatus": "unreachable"}}]
    attempts = []
    wait._trigger_rediscovery = lambda serials: attempts.append(elapsed[0]) if serials else None

    assert not wait.wait_for_post_add_switches(
        nxos_reload=["REAL1"],
        nxos_preserve=[],
        ready_without_reload=[],
        skip_greenfield_check=True,
        poap_rediscovery=poap_rediscovery,
    )
    assert attempts == expected_attempts


def test_switch_wait_utils_wait_for_discovery_success_failure_and_timeout(monkeypatch):
    """wait_for_discovery returns data on success and None on failed/timeout paths."""
    monkeypatch.setattr("ansible_collections.cisco.nd.plugins.module_utils.manage_switches.utils.time.sleep", lambda _seconds: None)

    wait = SwitchWaitUtils(SimpleNamespace(nd=FakeND()), "FAB1", ListLogger(), max_attempts=1, wait_interval=1, fabric_details_cache=SimpleNamespace())
    wait._get_discovery_status = lambda seed_ip: {"status": "ok", "ip": seed_ip}
    assert wait.wait_for_discovery("192.0.2.10", max_attempts=1, wait_interval=1) == {"status": "ok", "ip": "192.0.2.10"}

    wait._get_discovery_status = lambda seed_ip: {"status": "failed", "ip": seed_ip}
    assert wait.wait_for_discovery("192.0.2.10", max_attempts=1, wait_interval=1) is None

    wait._get_discovery_status = lambda seed_ip: {"status": "discovering", "ip": seed_ip}
    assert wait.wait_for_discovery("192.0.2.10", max_attempts=1, wait_interval=1) is None

    wait._wait_for_switches_in_fabric = lambda serials: True
    wait._wait_for_discovery_state = lambda serials, state: state == "ok"
    assert wait.wait_for_rma_switch_ready(["SERIAL1"]) is True

    wait._wait_for_switches_in_fabric = lambda serials: False
    assert wait.wait_for_rma_switch_ready(["SERIAL1"]) is False
