# Copyright: (c) 2026, Cisco and/or its affiliates.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

import json
from copy import deepcopy
from unittest.mock import Mock

import pytest
from ansible.module_utils import basic

from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.settings import (
    FabricExternalStreamingSettingsBlock,
    FabricTelemetrySettingsBlock,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import NDConfigCollection
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_fabric.settings import (
    ExternalStreamingSettingsOrchestrator,
    TelemetrySettingsOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.plugins.module_utils.rest.sender_nd import Sender
from ansible_collections.cisco.nd.plugins.modules import nd_fabric_external_streaming_settings


class _ModuleFinished(BaseException):
    def __init__(self, result):
        self.result = result


class _ArgumentModule(basic.AnsibleModule):
    def exit_json(self, **result):
        raise _ModuleFinished(result)

    def fail_json(self, **result):
        raise _ModuleFinished({**result, "failed": True})


@pytest.fixture
def fabric():
    return {
        "name": "fabric a",
        "category": "fabric",
        "management": {"type": "vxlanIbgp", "bgpAsn": "65001", "fabricMtu": 9136, "vrfLiteIpv6SubnetRange": "fd00::b22:0/112"},
        "telemetrySettings": {
            "flowCollection": {"trafficAnalytics": "compatibility", "trafficAnalyticsScope": "intraFabric", "flowCollectionModes": {}},
            "microburst": {"microburst": True, "sensitivity": "high"},
            "analysisSettings": {"isEnabled": False},
        },
        "externalStreamingSettings": {"email": [], "webhooks": []},
    }


def settings_orchestrator(orchestrator_class, fabric, version, monkeypatch):
    calls = Mock(return_value=deepcopy(fabric))
    monkeypatch.setattr(orchestrator_class, "_request", calls)
    rest_send = RestSend({"fabric_name": "fabric a"})
    rest_send.sender = Sender()
    rest_send.controller_product_version = version
    return orchestrator_class(rest_send=rest_send), calls


def prepare(orchestrator, requested, intent="merged", check_mode=False):
    model = orchestrator.model_class
    existing = NDConfigCollection.from_api_response(orchestrator.query_all(), model)
    proposed = NDConfigCollection.from_ansible_config([{"fabric_name": "fabric a", "intent": intent, "settings": model.input_settings(requested)}], model)
    orchestrator.prepare_mutations(existing=existing, proposed=proposed, check_mode=check_mode)
    return next(iter(proposed))


@pytest.fixture
def run_streaming_module(fabric, monkeypatch):
    """Run public argument handling and the real state machine against a local mock."""
    monkeypatch.setattr(nd_fabric_external_streaming_settings, "AnsibleModule", _ArgumentModule)
    if hasattr(basic, "_ANSIBLE_PROFILE"):
        monkeypatch.setattr(basic, "_ANSIBLE_PROFILE", "legacy")

    def run(settings, version, check_mode):
        current = deepcopy(fabric)
        calls = []

        def dispatch(sender):
            nonlocal current
            method, path = sender.verb.value, sender.path
            assert path == "/api/v1/manage/fabrics/fabric%20a"
            calls.append((method, deepcopy(sender.payload)))
            if method == "PUT":
                current = deepcopy(sender.payload)
            else:
                assert method == "GET"
            sender.response = {"RETURN_CODE": 200, "METHOD": method, "MESSAGE": "OK", "DATA": deepcopy(current) if method == "GET" else {}}

        monkeypatch.setattr(Sender, "commit", dispatch)
        monkeypatch.setattr(Sender, "get_product_version", lambda _sender: version)
        args = {
            "host": "offline.invalid",
            "username": "fixture",
            "password": "fixture",
            "fabric_name": current["name"],
            "state": "merged",
            "settings": settings,
            "_ansible_check_mode": check_mode,
        }
        monkeypatch.setattr(basic, "_ANSIBLE_ARGS", json.dumps({"ANSIBLE_MODULE_ARGS": args}).encode())
        with pytest.raises(_ModuleFinished) as finished:
            nd_fabric_external_streaming_settings.main()
        return finished.value.result, calls

    return run


@pytest.mark.parametrize("version", ["4.2.1", "4.3.1"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize(
    ("settings", "field"),
    [
        pytest.param({"email": [{"format": "private-invalid-value"}]}, "format", id="email-format"),
        pytest.param({"email": [{"collectionFrequencyInDays": "7"}]}, "collectionFrequencyInDays", id="email-frequency-numeric-string"),
        pytest.param({"email": [{"collectionFrequencyInDays": True}]}, "collectionFrequencyInDays", id="email-frequency-boolean"),
        pytest.param({"email": [{"onlyIncludeActiveAlerts": 1}]}, "onlyIncludeActiveAlerts", id="email-active-flag"),
        pytest.param({"email": [{"startDate": "2026-02-29T00:00:00Z"}]}, "startDate", id="email-date-time"),
        pytest.param({"email": [{"receiverEmail": ["private-invalid-value"]}]}, "receiverEmail", id="email-address"),
        pytest.param({"email": [{"collectionSettings": {"anomalies": ["minor"]}}]}, "collectionSettings", id="email-discriminator-required"),
        pytest.param({"email": [{"collectionSettings": {"collectionType": "private-invalid-value"}}]}, "collectionSettings", id="email-discriminator-value"),
        pytest.param(
            {"email": [{"collectionSettings": {"collectionType": "basic", "advisories": {"security": ["critical"]}}}]},
            "advisories",
            id="email-basic-shape",
        ),
        pytest.param(
            {"email": [{"collectionSettings": {"collectionType": "advanced", "riskAndConformanceReports": ["private-invalid-value"]}}]},
            "riskAndConformanceReports",
            id="email-report-choice",
        ),
        pytest.param({"message_bus": [{"collectionType": "private-invalid-value"}]}, "collectionType", id="message-bus-collection-type"),
        pytest.param(
            {"message_bus": [{"collectionSettings": {"collectionType": "advanced", "anomalies": ["warning"]}}]},
            "anomalies",
            id="message-bus-advanced-shape",
        ),
        pytest.param(
            {"message_bus": [{"collectionSettings": {"collectionType": "advanced", "anomalies": {"activeBugs": ["private-invalid-value"]}}}]},
            "activeBugs",
            id="message-bus-advanced-item-choice",
        ),
        pytest.param(
            {"message_bus": [{"collectionSettings": {"collectionType": "basic", "auditLogs": ["private-invalid-value"]}}]},
            "auditLogs",
            id="message-bus-audit-log-choice",
        ),
        pytest.param({"syslog": {"servers": [{"host": "private-invalid-value"}]}}, "servers", id="syslog-server-name"),
        pytest.param(
            {"syslog": {"collectionSettings": {"anomalies": ["private-invalid-value"]}}},
            "anomalies",
            id="syslog-anomaly-choice",
        ),
        pytest.param({"webhooks": [{"destination": 42}]}, "destination", id="webhook-destination-name"),
        pytest.param(
            {"webhooks": [{"collectionSettings": {"advisories": ["private-invalid-value"]}}]},
            "advisories",
            id="webhook-advisory-choice",
        ),
    ],
)
def test_streaming_module_rejects_invalid_authored_values_before_request(run_streaming_module, settings, field, version, check_mode):
    result, calls = run_streaming_module(settings, version, check_mode)

    assert result["failed"] is True
    assert result["changed"] is False
    assert field in result["msg"]
    expected = {"format": ("'html'", "'text'"), "collectionFrequencyInDays": ("expected an integer",)}.get(field, ())
    assert all(detail in result["msg"] for detail in expected)
    assert "private-invalid-value" not in result["msg"]
    assert calls == []


@pytest.mark.parametrize("version", ["4.2.1", "4.3.1"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_streaming_module_keeps_valid_authored_wire_values(run_streaming_module, version, check_mode):
    settings = {
        "email": [
            {
                "name": "posture",
                "receiverEmail": ["fixture@example.invalid"],
                "format": "html",
                "startDate": "2028-02-29T16:00:00Z",
                "collectionFrequencyInDays": 7,
                "collectionSettings": {"collectionType": "basic", "anomalies": ["warning"], "riskAndConformanceReports": ["hardware"]},
                "onlyIncludeActiveAlerts": False,
            },
            {"name": "security", "format": "text", "collectionSettings": {"collectionType": "advanced", "advisories": {"security": ["critical"]}}},
        ],
        "message_bus": [
            {
                "server": "fabric-broker",
                "collectionType": "alertsAndEvents",
                "collectionSettings": {
                    "collectionType": "advanced",
                    "anomalies": {"activeBugs": ["critical"]},
                    "advisories": {"security": ["major"]},
                    "statistics": ["interfaces"],
                    "faults": ["info"],
                    "auditLogs": ["creation"],
                },
            },
            {"server": "event-broker", "collectionType": "alertsAndEvents", "collectionSettings": {"collectionType": "basic", "advisories": ["major"]}},
        ],
        "syslog": {"servers": ["fabric-logs"], "facility": "local7", "collectionSettings": {"anomalies": ["minor"]}},
        "webhooks": [{"destination": "fabric-hooks", "collectionSettings": {"advisories": ["critical"]}}],
    }

    result, calls = run_streaming_module(settings, version, check_mode)

    assert not result.get("failed"), result
    assert result["changed"] is True
    assert result["after"] == settings
    assert [method for method, _payload in calls] == (["GET"] if check_mode else ["GET", "PUT", "GET"])
    if not check_mode:
        expected = {(key if key != "message_bus" else "messageBus"): value for key, value in settings.items()}
        assert calls[1][1]["externalStreamingSettings"] == expected


@pytest.mark.parametrize("version", ["4.2.1", "4.3.1"])
def test_streaming_module_keeps_untouched_controller_values(run_streaming_module, fabric, version):
    retained = {"email": [{"format": "controller-only-format"}], "syslog": {"servers": [7]}}
    fabric["externalStreamingSettings"].update(retained)
    supplied = {"webhooks": [{"destination": "fabric-hooks"}]}

    result, calls = run_streaming_module(supplied, version, check_mode=False)

    assert not result.get("failed"), result
    assert result["changed"] is True
    assert [method for method, _payload in calls] == ["GET", "PUT", "GET"]
    assert calls[1][1]["externalStreamingSettings"] == {**retained, **supplied}


@pytest.mark.parametrize("version", ["4.2.1", "4.3.1"])
@pytest.mark.parametrize(
    ("orchestrator_class", "requested", "key", "expected"),
    [
        (TelemetrySettingsOrchestrator, {"microburst": {"microburst": False}}, "telemetrySettings", {"microburst": False, "sensitivity": "high"}),
        (ExternalStreamingSettingsOrchestrator, {"webhooks": []}, "externalStreamingSettings", None),
    ],
)
def test_fabric_settings_get_and_put_preserve_the_rest(version, orchestrator_class, requested, key, expected, fabric, monkeypatch):
    if key == "externalStreamingSettings":
        fabric[key]["webhooks"] = [{"destination": "sink"}]
    orchestrator, calls = settings_orchestrator(orchestrator_class, fabric, version, monkeypatch)
    item = prepare(orchestrator, requested)
    orchestrator.update(item)
    get_call, put_call = [call.kwargs for call in calls.call_args_list]
    assert get_call["verb"].value == "GET"
    assert put_call["verb"].value == "PUT"
    assert get_call["path"] == put_call["path"] == "/api/v1/manage/fabrics/fabric%20a"
    body = put_call["data"]
    assert {name: value for name, value in body.items() if name != key} == {name: value for name, value in fabric.items() if name != key}
    if expected is None:
        assert body[key] == {"email": [], "webhooks": []}
    else:
        assert body[key] == {**fabric[key], "microburst": expected}


def test_fabric_settings_gates_unsafe_updates_even_in_check_mode(fabric, monkeypatch):
    fabric["management"]["opaqueConfig"] = "do not lose"
    orchestrator, calls = settings_orchestrator(TelemetrySettingsOrchestrator, fabric, "4.3.1", monkeypatch)
    with pytest.raises(ValueError, match="management.opaqueConfig"):
        prepare(orchestrator, {"microburst": {"microburst": False}}, check_mode=True)
    assert calls.call_count == 1


def test_fabric_settings_only_updates_the_named_resource(fabric, monkeypatch):
    fabric["name"] = "some-other-fabric"
    orchestrator, calls = settings_orchestrator(ExternalStreamingSettingsOrchestrator, fabric, "4.3.1", monkeypatch)
    with pytest.raises(ValueError, match="exact requested fabric"):
        prepare(orchestrator, {"webhooks": []})
    assert calls.call_count == 1


def test_verifies_an_accepted_put_via_fresh_get(fabric, monkeypatch):
    orchestrator, calls = settings_orchestrator(TelemetrySettingsOrchestrator, fabric, "4.3.1", monkeypatch)
    requested = prepare(orchestrator, {"microburst": {"microburst": False}})
    orchestrator.update(requested)
    returned = deepcopy(fabric)
    returned["telemetrySettings"]["microburst"]["microburst"] = False
    calls.return_value = returned
    observed = orchestrator.verify_update(requested)
    assert observed.settings["microburst"]["microburst"] is False
    assert [call.kwargs["verb"].value for call in calls.call_args_list] == ["GET", "PUT", "GET"]


@pytest.mark.parametrize("collateral_change", [False, True])
def test_accepted_put_fails_on_unconfirmed_or_unrelated_readback(fabric, monkeypatch, collateral_change):
    monkeypatch.setattr("ansible_collections.cisco.nd.plugins.module_utils.orchestrators.manage_fabric.settings.sleep", lambda delay: None)
    orchestrator, calls = settings_orchestrator(TelemetrySettingsOrchestrator, fabric, "4.3.1", monkeypatch)
    requested = prepare(orchestrator, {"microburst": {"microburst": False}})
    orchestrator.update(requested)
    if collateral_change:
        calls.return_value["management"]["fabricMtu"] = 1500
    error = "outside the requested settings block" if collateral_change else "fresh GETs did not confirm the requested settings"
    with pytest.raises(ValueError, match=error):
        orchestrator.verify_update(requested)
    assert sum(call.kwargs["verb"].value == "PUT" for call in calls.call_args_list) == 1


@pytest.mark.parametrize("intent", ["replaced", "deleted"])
def test_fabric_settings_reset_uses_fabric_specific_defaults_and_keeps_unowned_fields(intent):
    model = FabricTelemetrySettingsBlock
    current = model(fabric_name="lab", fabric_type="vxlanIbgp", settings={"flowCollection": {"trafficAnalyticsScope": "intraFabric"}})
    replacement = model(fabric_name="lab", intent=intent).prepare_for_replacement(current)
    updated = model.replace_owned_settings({"flowCollection": {"flowCollectionModes": {}}}, replacement.settings)
    assert updated == {"flowCollection": {"trafficAnalyticsScope": "interFabric", "flowCollectionModes": {}}}


def test_fabric_settings_streaming_merge_replaces_supplied_opaque_mapping():
    model = FabricExternalStreamingSettingsBlock
    existing = model(fabric_name="lab", settings={"email": [], "syslog": {"facility": "local0", "servers": []}})
    desired = model(fabric_name="lab", settings={"syslog": {"servers": []}}).prepare_for_replacement(existing)
    assert desired.settings == {"email": [], "syslog": {"servers": []}}


def test_email_readback_can_echo_empty_basic_risk_reports_and_reapply_without_a_write(fabric, monkeypatch):
    orchestrator, calls = settings_orchestrator(ExternalStreamingSettingsOrchestrator, fabric, "4.3.1", monkeypatch)
    profile = {"name": "test", "collectionSettings": {"collectionType": "basic", "anomalies": ["critical"], "advisories": []}}
    item = prepare(orchestrator, {"email": [profile]})
    orchestrator.update(item)
    assert calls.call_args.kwargs["data"]["externalStreamingSettings"]["email"] == [profile]
    observed = deepcopy(profile)
    observed["collectionSettings"]["riskAndConformanceReports"] = []
    returned = deepcopy(fabric)
    returned["externalStreamingSettings"]["email"] = [observed]
    calls.return_value = returned
    assert orchestrator.verify_update(item).settings["email"] == [observed]

    prepare(orchestrator, {"email": [profile]})
    with pytest.raises(ValueError, match="writable fabric request was not prepared"):
        orchestrator.update(item)
    assert sum(call.kwargs["verb"].value == "PUT" for call in calls.call_args_list) == 1


@pytest.mark.parametrize(("collection_type", "reports"), [("basic", ["software"]), ("advanced", [])])
def test_email_comparison_preserves_meaningful_or_unverified_collection_differences(collection_type, reports):
    model = FabricExternalStreamingSettingsBlock
    profile = {"name": "test", "collectionSettings": {"collectionType": collection_type}}
    existing = model(
        fabric_name="lab", settings={"email": [{**profile, "collectionSettings": {**profile["collectionSettings"], "riskAndConformanceReports": reports}}]}
    )
    requested = model(fabric_name="lab", settings={"email": [profile]})
    assert not existing.get_diff(requested)
