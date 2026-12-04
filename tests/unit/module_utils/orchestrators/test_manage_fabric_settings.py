# Copyright: (c) 2026, Cisco and/or its affiliates.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

from copy import deepcopy
from unittest.mock import Mock

import pytest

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
