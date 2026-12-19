# Copyright: (c) 2026, Matt Tarkington (@mtarking)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for the VXLAN Fabric Group (MSD) model.

Focus areas (PR #246 review remediation):
- Secret handling: BGP/CloudSec keys masked in config/diff output but sent in the
  API payload, and marked ``no_log`` in the generated argument spec.
- Downstream VNI ranges: documented defaults are emitted instead of blank ranges.
- Format validation: IP/CIDR/pattern constraints match the OpenAPI schema and the
  CloudSec key never leaks its value in validation errors.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from ansible_collections.cisco.nd.plugins.module_utils.models.manage_fabric_group.manage_fabric_group_vxlan import (
    FabricGroupVxlanModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import (
    NDConfigCollection,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd_output import NDOutput

MASK = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"
# ND enforces exact CloudSec key lengths per algorithm: 66 hex for AES_128_CMAC, 130 for AES_256_CMAC.
VALID_CS_KEY_128 = "ab" * 33
VALID_CS_KEY_256 = "ab" * 65


def _model(management: dict) -> FabricGroupVxlanModel:
    return FabricGroupVxlanModel.from_config({"fabric_name": "MSD1", "management": management})


# =============================================================================
# Downstream VNI defaults
# =============================================================================


def test_manage_fabric_group_vxlan_00010():
    """
    # Summary

    Verify downstream VNI ranges default to the documented values in the payload
    when downstream VNI is enabled and no ranges are supplied.

    ## Test

    - downstreamVni is True
    - downstreamL2VniRange == "10030000-10049000"
    - downstreamL3VniRange == "10050000-10059000"
    """
    mgmt = _model({"downstream_vni": True}).to_payload()["management"]
    assert mgmt["downstreamVni"] is True
    assert mgmt["downstreamL2VniRange"] == "10030000-10049000"
    assert mgmt["downstreamL3VniRange"] == "10050000-10059000"


def test_manage_fabric_group_vxlan_00020():
    """
    # Summary

    Verify downstream VNI ranges carry the documented defaults even when the
    toggle is off (matches the ND schema defaults; no blank ranges are sent).

    ## Test

    - downstreamVni is False
    - Both downstream ranges are the documented defaults, never blank
    """
    mgmt = _model({}).to_payload()["management"]
    assert mgmt["downstreamVni"] is False
    assert mgmt["downstreamL2VniRange"] == "10030000-10049000"
    assert mgmt["downstreamL3VniRange"] == "10050000-10059000"


# =============================================================================
# Secret handling (BGP / CloudSec keys)
# =============================================================================


def test_manage_fabric_group_vxlan_00100():
    """
    # Summary

    Verify secret keys carry their real value in the API payload.

    ## Test

    - multisiteInterConnectBgpKey and cloudSecKey equal the provided values
    """
    mgmt = _model(
        {
            "multisite_inter_connect_bgp_key": "0123456789abcdef",
            "cloud_sec_key": VALID_CS_KEY_128,
        }
    ).to_payload()["management"]
    assert mgmt["multisiteInterConnectBgpKey"] == "0123456789abcdef"
    assert mgmt["cloudSecKey"] == VALID_CS_KEY_128


def test_manage_fabric_group_vxlan_00110():
    """
    # Summary

    Verify secret keys are masked in the Ansible config output.

    ## Test

    - to_config() masks both secret fields with the no_log sentinel
    """
    mgmt = _model(
        {
            "multisite_inter_connect_bgp_key": "0123456789abcdef",
            "cloud_sec_key": VALID_CS_KEY_128,
        }
    ).to_config()["management"]
    assert mgmt["multisite_inter_connect_bgp_key"] == MASK
    assert mgmt["cloud_sec_key"] == MASK


def test_manage_fabric_group_vxlan_00120():
    """
    # Summary

    Verify secret keys are masked in the diff dictionary.

    ## Test

    - to_diff_dict() masks both secret fields with the no_log sentinel
    """
    diff = _model(
        {
            "multisite_inter_connect_bgp_key": "0123456789abcdef",
            "cloud_sec_key": VALID_CS_KEY_128,
        }
    ).to_diff_dict()["management"]
    assert diff["multisiteInterConnectBgpKey"] == MASK
    assert diff["cloudSecKey"] == MASK


def test_manage_fabric_group_vxlan_00130():
    """
    # Summary

    Verify secret keys are flagged no_log in the generated argument spec.

    ## Test

    - management.multisite_inter_connect_bgp_key.no_log is True
    - management.cloud_sec_key.no_log is True
    - Both are typed as str for Ansible
    """
    mgmt = FabricGroupVxlanModel.get_argument_spec()["config"]["options"]["management"]["options"]
    assert mgmt["multisite_inter_connect_bgp_key"]["no_log"] is True
    assert mgmt["cloud_sec_key"]["no_log"] is True
    assert mgmt["multisite_inter_connect_bgp_key"]["type"] == "str"
    assert mgmt["cloud_sec_key"]["type"] == "str"


def test_manage_fabric_group_vxlan_00140():
    """
    # Summary

    Verify a secret parsed from an API response is still masked in config output.

    ## Test

    - from_response() accepts cloudSecKey, to_config() masks it
    """
    model = FabricGroupVxlanModel.from_response(
        {
            "name": "MSD1",
            "category": "fabricGroup",
            "management": {"type": "vxlan", "cloudSecKey": VALID_CS_KEY_128},
        }
    )
    assert model.to_config()["management"]["cloud_sec_key"] == MASK
    assert model.to_payload()["management"]["cloudSecKey"] == VALID_CS_KEY_128


# =============================================================================
# Format validation — valid inputs
# =============================================================================


@pytest.mark.parametrize("mac", ("2020.0000.00aa", "20:20:00:00:00:aa", "20-20-00-00-00-aa", "2020000000aa"))
def test_manage_fabric_group_vxlan_anycast_mac_normalization(mac: str) -> None:
    """Equivalent anycast MAC input formats serialize to lowercase dotted notation."""
    model = _model({"anycast_gateway_mac": mac})
    response = FabricGroupVxlanModel.from_response(
        {
            "name": "MSD1",
            "category": "fabricGroup",
            "management": {"type": "vxlan", "anycastGatewayMac": mac},
        }
    )

    assert model.management.anycast_gateway_mac == "2020.0000.00aa"
    assert model.to_payload()["management"]["anycastGatewayMac"] == "2020.0000.00aa"
    assert response.management.anycast_gateway_mac == "2020.0000.00aa"
    assert model.get_diff(response) is True


@pytest.mark.parametrize("invalid", ("20:20:00:00:00:zz", "2020.0000.00a", "2020.0000.00aa.0000", "20:20-00:00:00:aa"))
def test_manage_fabric_group_vxlan_rejects_invalid_anycast_mac(invalid: str) -> None:
    """Malformed, mixed-separator, and incomplete anycast MACs are rejected."""
    with pytest.raises(ValidationError, match="MAC address"):
        _model({"anycast_gateway_mac": invalid})


@pytest.mark.parametrize(
    "management",
    [
        {"multisite_loopback_ip_range": "10.1.0.0/24", "multisite_underlay_subnet_range": "10.2.0.0/24"},
        {"multisite_loopback_ipv6_range": "fd00::1:0/120", "multisite_underlay_ipv6_subnet_range": "fd00::2:0/120"},
        {"security_group_tag_prefix": "SG-1_"},
        {"scheduled_backup_time": "00:00"},
        {"scheduled_backup_time": "23:59"},
        {"cloud_sec_key": VALID_CS_KEY_128},
        {"cloud_sec_algorithm": "AES_256_CMAC", "cloud_sec_key": VALID_CS_KEY_256},
        {"multisite_overlay_inter_connect_type": "routeServer", "route_server_collection": [{"route_server_ip": "1.2.3.4", "route_server_asn": "65001"}]},
        {"multisite_overlay_inter_connect_type": "routeServer", "route_server_collection": [{"route_server_ip": "2001:db8::1", "route_server_asn": "65001"}]},
    ],
)
def test_manage_fabric_group_vxlan_00200(management):
    """
    # Summary

    Verify valid IP/CIDR/pattern/secret inputs are accepted.

    ## Test

    - Model construction succeeds for each valid management fragment
    """
    assert _model(management) is not None


# =============================================================================
# Format validation — invalid inputs
# =============================================================================


@pytest.mark.parametrize(
    "management",
    [
        {"multisite_loopback_ip_range": "not-an-ip"},
        {"multisite_underlay_subnet_range": "10.1.1.1/33"},  # invalid prefix length
        {"multisite_loopback_ipv6_range": "10.1.0.0/24"},  # IPv4 in IPv6 field
        {"multisite_underlay_ipv6_subnet_range": "zzzz::/120"},
        {"security_group_tag_prefix": "SG!"},  # illegal char
        {"scheduled_backup_time": "24:00"},  # hour out of range
        {"scheduled_backup_time": "9:00"},  # not zero-padded
        {"cloud_sec_key": "zz11"},  # non-hex
        {"cloud_sec_key": "abcdef0123"},  # valid hex but wrong length for AES_128_CMAC (needs 66)
        {"cloud_sec_algorithm": "AES_256_CMAC", "cloud_sec_key": VALID_CS_KEY_128},  # 66 too short for AES_256 (needs 130)
        {"multisite_overlay_inter_connect_type": "routeServer", "route_server_collection": [{"route_server_ip": "999.1.1.1", "route_server_asn": "65001"}]},
    ],
)
def test_manage_fabric_group_vxlan_00300(management):
    """
    # Summary

    Verify invalid IP/CIDR/pattern/secret inputs are rejected.

    ## Test

    - Model construction raises ValidationError for each invalid fragment
    """
    with pytest.raises(ValidationError):
        _model(management)


@pytest.mark.parametrize(
    ("field", "alias", "address", "prefix", "default"),
    (
        ("multisite_loopback_ip_range", "multisiteLoopbackIpRange", "10.190.10.0", 24, "10.10.0.0/24"),
        ("multisite_underlay_subnet_range", "multisiteUnderlaySubnetRange", "10.190.11.0", 24, "10.10.1.0/24"),
        ("multisite_loopback_ipv6_range", "multisiteLoopbackIpv6Range", "fd00::b10:0", 120, "fd00::a10:0/120"),
        ("multisite_underlay_ipv6_subnet_range", "multisiteUnderlayIpv6SubnetRange", "fd00::b11:0", 120, "fd00::a11:0/120"),
    ),
)
def test_multisite_pool_requires_an_explicit_prefix(field, alias, address, prefix, default):
    with pytest.raises(ValidationError, match="explicit prefix length"):
        _model({field: address})

    value = f"{address}/{prefix}"
    payload = _model({field: value}).to_payload()
    assert payload["management"][alias] == value
    assert FabricGroupVxlanModel.from_response(payload).to_payload()["management"][alias] == value
    assert _model({}).to_payload()["management"][alias] == default


def test_manage_fabric_group_vxlan_00310():
    """
    # Summary

    Verify an invalid CloudSec key never leaks its value in the error message.

    ## Test

    - ValidationError text does not contain the supplied secret
    - hide_input_in_errors suppresses the pydantic input_value echo
    """
    secret = "LEAK_ME_zz"
    with pytest.raises(ValidationError) as exc:
        _model({"cloud_sec_key": secret})
    assert secret not in str(exc.value)


@pytest.mark.parametrize("length", [1, 80, 160, 161, 164])
def test_manage_fabric_group_vxlan_00320(length):
    """
    # Summary

    Verify accepted multisite inter-connect BGP key lengths.

    ## Test

    - Keys of 1..164 characters are accepted, matching the native templates
    """
    model = _model({"multisite_inter_connect_bgp_key": "a" * length})
    assert len(model.management.multisite_inter_connect_bgp_key.get_secret_value()) == length


@pytest.mark.parametrize("length", [165, 256, 257])
def test_manage_fabric_group_vxlan_00330(length):
    """
    # Summary

    Verify over-length multisite inter-connect BGP keys are rejected.

    ## Test

    - Keys longer than the native templates' limit of 164 characters raise
      ValidationError before they reach the controller.
    """
    with pytest.raises(ValidationError):
        _model({"multisite_inter_connect_bgp_key": "a" * length})


def test_manage_fabric_group_vxlan_00340():
    """
    # Summary

    Verify an empty multisite inter-connect BGP key is treated as unset.

    ## Test

    - An empty string is dropped rather than failing min_length, so the key is
      omitted from the payload and ND keeps its own behaviour
    """
    model = _model({"multisite_inter_connect_bgp_key": ""})
    assert model.management.multisite_inter_connect_bgp_key is None
    assert "multisiteInterConnectBgpKey" not in model.to_payload()["management"]


def test_manage_fabric_group_vxlan_00350():
    """Verify gathered is supported while config remains optional at model level."""
    argument_spec = FabricGroupVxlanModel.get_argument_spec()

    assert argument_spec["state"]["choices"] == [
        "merged",
        "replaced",
        "deleted",
        "overridden",
        "gathered",
    ]
    assert argument_spec["config"]["required"] is False


def test_manage_fabric_group_vxlan_00360():
    """Gathered output excludes secrets and retains reusable public settings."""
    bgp_secret = "0123456789abcdef"
    cloud_sec_secret = VALID_CS_KEY_128
    response = {
        "name": "MSD1",
        "category": "fabricGroup",
        "management": {
            "type": "vxlan",
            "l2VniRange": "30000-49000",
            "multisiteInterConnectBgpKey": bgp_secret,
            "cloudSecKey": cloud_sec_secret,
        },
    }
    collection = NDConfigCollection.from_api_response(
        response_data=[response],
        model_class=FabricGroupVxlanModel,
    )
    output = NDOutput(output_level="normal", state="gathered")
    output.assign(
        after=collection,
        gathered_spec=FabricGroupVxlanModel.get_argument_spec()["config"]["options"],
    )

    result = output.format()
    management = result["gathered"][0]["management"]

    assert result["changed"] is False
    assert result["before"] == []
    assert result["after"] == []
    assert result["gathered"][0]["fabric_name"] == "MSD1"
    assert management["l2_vni_range"] == "30000-49000"
    assert "multisite_inter_connect_bgp_key" not in management
    assert "cloud_sec_key" not in management
    assert bgp_secret not in repr(result)
    assert cloud_sec_secret not in repr(result)

    replayed = FabricGroupVxlanModel.from_config(result["gathered"][0]).to_payload()["management"]
    assert "multisiteInterConnectBgpKey" not in replayed
    assert "cloudSecKey" not in replayed


def test_manage_fabric_group_vxlan_00400():
    """
    # Summary

    Verify the controller's read-only security-group status is never replayed.

    ## Test

    - Response parsing accepts and strips securityGroupStatus.
    - Payload, config, gathered output, diff, and argument spec omit the field.
    """
    model = FabricGroupVxlanModel.from_response(
        {
            "name": "MSD1",
            "category": "fabricGroup",
            "management": {"type": "vxlan", "securityGroupStatus": "enabled"},
        }
    )
    management_spec = FabricGroupVxlanModel.get_argument_spec()["config"]["options"]["management"]["options"]

    assert "securityGroupStatus" not in model.to_payload()["management"]
    assert "security_group_status" not in model.to_config()["management"]
    assert "security_group_status" not in model.to_gathered_config()["management"]
    assert "securityGroupStatus" not in model.to_diff_dict()["management"]
    assert "security_group_status" not in management_spec
