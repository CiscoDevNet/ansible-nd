# Copyright: (c) 2026, Cisco and/or its affiliates.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

from copy import deepcopy

import pytest

from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.settings_write_contract import (
    build_preserved_fabric_payload,
    project_current_settings_block,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric.settings_write_contract_data import VARIANTS


def current_fabric(fabric_type="vxlanIbgp", **management):
    fabric = {"name": "fabric-test", "category": "fabric", "management": {"type": fabric_type}}
    if fabric_type != "externalConnectivity":
        fabric["management"]["bgpAsn"] = "65000"
    fabric["management"].update(management)
    return fabric


@pytest.mark.parametrize(("release", "fabric_type"), VARIANTS)
def test_projects_all_supported_variants_without_adding_defaults(release, fabric_type):
    current = current_fabric(fabric_type)
    assert build_preserved_fabric_payload(current, release) == current


@pytest.mark.parametrize("release", ("4.2.1", "4.3.1"))
def test_preserves_nondefault_and_nonpublic_settings_copies_containers_and_removes_controller_metadata(release):
    attributes = {
        "srcIp": "192.0.2.0/24",
        "dstIp": "198.51.100.0/24",
        "srcPort": "1024",
        "dstPort": "443",
        "protocol": "TCP",
        "bidirectional": False,
    }
    current = current_fabric(
        securityGroupStatus="enabled",
        nxapiHttp=False,
        bgpAuthentication=True,
        bgpAuthenticationKey="0123456789AB",
        vrfLiteIpv6SubnetRange="fd00::fe:0/112",
        vrfLiteIpv6SubnetTargetMask=124,
        fabricDesignSettings={"leafCount": 3},
    )
    current.update(
        alertSuspend="enabled",
        telemetrySettings={
            "analysisSettings": {"isEnabled": False},
            "energyManagement": {"cost": 0.31},
            "flowCollection": {
                "trafficAnalytics": "disabled",
                "flowCollectionModes": {"netFlow": False, "flowTelemetry": False},
                "operatingMode": "flowTelemetry",
                "flowRules": {
                    "vrfFlowRules": [
                        {"name": "vrf-flow-rule", "uuid": "nd-rule-id", "attributes": [{**attributes, "attributeId": "nd-generated"}]},
                    ],
                },
            },
        },
        externalStreamingSettings={
            "email": [{"name": "example", "collectionSettings": {"collectionType": "advanced", "anomalies": {"activeBugs": ["major"]}}}],
            "messageBus": [],
            "webhooks": [{"destination": "webhook-reference", "collectionSettings": {"advisories": ["critical"], "anomalies": ["major"]}}],
        },
    )
    original = deepcopy(current)

    payload = build_preserved_fabric_payload(current, release)

    assert current == original
    assert payload == {
        **current_fabric(
            nxapiHttp=False,
            bgpAuthentication=True,
            bgpAuthenticationKey="0123456789AB",
            vrfLiteIpv6SubnetRange="fd00::fe:0/112",
            vrfLiteIpv6SubnetTargetMask=124,
            fabricDesignSettings={"leafCount": 3},
        ),
        "telemetrySettings": {
            "analysisSettings": {"isEnabled": False},
            "flowCollection": {
                "trafficAnalytics": "disabled",
                "flowCollectionModes": {"netFlow": False, "flowTelemetry": False},
                "flowRules": {"vrfFlowRules": [{"name": "vrf-flow-rule", "attributes": [attributes]}]},
            },
        },
        "externalStreamingSettings": original["externalStreamingSettings"],
    }
    assert payload["externalStreamingSettings"]["email"] is not current["externalStreamingSettings"]["email"]


def test_accepts_only_release_applicable_management_paths():
    current = current_fabric(ntpAuthAlgorithm="md5")
    with pytest.raises(ValueError, match=r"management.ntpAuthAlgorithm.*unclassified"):
        build_preserved_fabric_payload(current, "4.2.1")
    assert build_preserved_fabric_payload(current, "4.3.1") == current


@pytest.mark.parametrize("release", ("4.2(1)", "4.3.1"))
def test_retains_returned_flat_fabric_designer_settings(release):
    current = current_fabric(leafCount=4, spineCount=2, borderCount=0, breakoutSpineInterfaces=False, designerUseRobotPassword=True)
    assert build_preserved_fabric_payload(current, release) == current


def test_project_current_settings_checks_only_the_selected_block():
    current = current_fabric(bgpAuthentication=True, bgpAuthenticationKey="********", unclassified=True)
    current["telemetrySettings"] = {
        "analysisSettings": {"isEnabled": False},
        "energyManagement": {"cost": 0.31},
        "flowCollection": {"trafficAnalytics": "disabled", "operatingMode": "flowTelemetry", "flowCollectionModes": {}},
    }
    assert project_current_settings_block(current, "4.2.1", "telemetrySettings") == {
        "analysisSettings": {"isEnabled": False},
        "flowCollection": {"trafficAnalytics": "disabled", "flowCollectionModes": {}},
    }
    assert project_current_settings_block(current, "4.2.1", "externalStreamingSettings") == {}
    with pytest.raises(ValueError, match=r"management.bgpAuthenticationKey.*usable secret"):
        build_preserved_fabric_payload(current, "4.2.1")


def test_existing_management_name_must_match_the_fabric_name():
    current = current_fabric(name="fabric-test")
    assert build_preserved_fabric_payload(current, "4.3.1") == current
    current["management"]["name"] = "different-fabric"
    with pytest.raises(ValueError, match=r"management.name.*differs"):
        build_preserved_fabric_payload(current, "4.3.1")


@pytest.mark.parametrize("release", ("4.2.1.10", "4.3.1a", "4.4.1", ""))
def test_rejects_unverified_product_releases(release):
    with pytest.raises(ValueError, match="controller product release"):
        build_preserved_fabric_payload(current_fabric(), release)


def test_rejects_unclassified_response_keys_with_path_only():
    current = current_fabric()
    current["externalStreamingSettings"] = {"webhooks": [{"unknownField": "synthetic-sensitive-mark"}]}
    with pytest.raises(ValueError, match=r"externalStreamingSettings.webhooks\[\].unknownField") as error:
        build_preserved_fabric_payload(current, "4.3.1")
    assert "synthetic-sensitive-mark" not in str(error.value)


@pytest.mark.parametrize("value", ("********", "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER", "<redacted>", None, ""))
def test_refuses_masked_or_missing_required_secret(value):
    current = current_fabric(bgpAuthentication=True)
    if value is not None:
        current["management"]["bgpAuthenticationKey"] = value
    with pytest.raises(ValueError, match=r"management.bgpAuthenticationKey.*usable secret"):
        build_preserved_fabric_payload(current, "4.3.1")


def test_refuses_an_existing_keychain_entry_without_secret():
    current = current_fabric(isisAuthUseKeyEntries=True, isisKeys=[{"keyId": 20}])
    with pytest.raises(ValueError, match=r"management.isisKeys\[\].keyString"):
        build_preserved_fabric_payload(current, "4.3.1")


def test_fails_closed_for_campus_field_known_to_be_rejected_by_put():
    current = current_fabric("vxlanCampus", iosXeLeafFreeform="configured value")
    with pytest.raises(ValueError, match=r"management.iosXeLeafFreeform.*rejects it"):
        build_preserved_fabric_payload(current, "4.3.1")
