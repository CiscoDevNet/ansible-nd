# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Cisco Systems, Inc.

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for l3out.py

Tests the L3Out Pydantic model classes.
"""

from __future__ import annotations

import copy
from contextlib import contextmanager

import pytest  # pylint: disable=unused-import
from ansible_collections.cisco.nd.plugins.module_utils.models.l3out.l3out import (
    BgpRoutingModel,
    ConnectivityDetailsModel,
    FabricBgpDetailsModel,
    Ipv4PeeringModel,
    Ipv6PeeringModel,
    L3OutModel,
    LinkModel,
    RoutingDetailsModel,
    StaticRouteModel,
    StaticRoutingModel,
    SwitchDetailsModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import NDConfigCollection
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_plan import NDStatePlanner
from pydantic import ValidationError  # pylint: disable=unused-import


@contextmanager
def does_not_raise():
    """A context manager that does not raise an exception."""
    yield


# =============================================================================
# Test data constants
# =============================================================================

SAMPLE_API_RESPONSE = {
    "name": "test-l3out",
    "fabric1Name": "DC1-Fabric",
    "fabric2Name": "External-Fabric",
    "vrf1Name": "production",
    "vrf2Name": "external",
    "configuredFabrics": "both",
    "ipVersion": "ipv4",
    "connectivityDetails": {
        "routingInterfaceType": "routed",
        "links": [
            {
                "mtu": 9216,
                "ipv4MaskLength": 30,
                "switch1Details": {
                    "switchId": "FDO12345678",
                    "interfaceName": "Ethernet1/1",
                    "ipv4Address": "10.0.0.1",
                    "routingTag": 12345,
                },
                "switch2Details": {
                    "switchId": "FDO87654321",
                    "interfaceName": "Ethernet1/1",
                    "ipv4Address": "10.0.0.2",
                    "routingTag": 54321,
                },
            }
        ],
    },
    "routingDetails": {
        "routingProtocol": "bgp",
        "bfd": True,
        "holdInterval": 180,
        "keepAliveInterval": 60,
        "fabric1Details": {
            "advertiseDefaultRoute": True,
            "ipv4PeeringDetails": {
                "ipv4RouteMapIn": "rm-in",
                "ipv4RouteMapOut": "rm-out",
            },
        },
    },
}

SAMPLE_ANSIBLE_CONFIG = {
    "name": "test-l3out",
    "fabric1_name": "DC1-Fabric",
    "fabric2_name": "External-Fabric",
    "vrf1_name": "production",
    "vrf2_name": "external",
    "configured_fabrics": "both",
    "ip_version": "ipv4",
    "connectivity_details": {
        "routing_interface_type": "routed",
        "links": [
            {
                "mtu": 9216,
                "ipv4_mask_length": 30,
                "switch1_details": {
                    "switch_id": "FDO12345678",
                    "interface_name": "Ethernet1/1",
                    "interface_ipv4_address": "10.0.0.1",
                    "routing_tag": 12345,
                },
                "switch2_details": {
                    "switch_id": "FDO87654321",
                    "interface_name": "Ethernet1/1",
                    "interface_ipv4_address": "10.0.0.2",
                    "routing_tag": 54321,
                },
            }
        ],
    },
    "routing_details": {
        "routing_protocol": "bgp",
        "bgp": {
            "bfd": True,
            "hold_interval": 180,
            "keep_alive_interval": 60,
            "fabric1_details": {
                "advertise_default_route": True,
                "ipv4_peering_details": {
                    "ipv4_route_map_in": "rm-in",
                    "ipv4_route_map_out": "rm-out",
                },
            },
        },
    },
}


# =============================================================================
# Test: Ipv4PeeringModel
# =============================================================================


def test_l3out_00010():
    """
    # Summary

    Verify Ipv4PeeringModel field defaults.

    ## Test

    - Instantiate with no arguments
    - All fields default to None

    ## Classes and Methods

    - Ipv4PeeringModel.__init__()
    """
    with does_not_raise():
        instance = Ipv4PeeringModel()
    assert instance.ipv4_route_map_in is None
    assert instance.ipv4_route_map_out is None


def test_l3out_00020():
    """
    # Summary

    Verify Ipv4PeeringModel construction with snake_case names.

    ## Test

    - Construct with Python field names
    - All values accessible

    ## Classes and Methods

    - Ipv4PeeringModel.__init__()
    """
    with does_not_raise():
        instance = Ipv4PeeringModel(
            ipv4_route_map_in="rm-in",
            ipv4_route_map_out="rm-out",
        )
    assert instance.ipv4_route_map_in == "rm-in"
    assert instance.ipv4_route_map_out == "rm-out"


def test_l3out_00030():
    """
    # Summary

    Verify Ipv4PeeringModel construction with camelCase aliases.

    ## Test

    - Construct with API alias names
    - Values accessible by Python names

    ## Classes and Methods

    - Ipv4PeeringModel.__init__()
    """
    with does_not_raise():
        instance = Ipv4PeeringModel(
            ipv4RouteMapIn="rm-in-alias",
            ipv4RouteMapOut="rm-out-alias",
        )
    assert instance.ipv4_route_map_in == "rm-in-alias"
    assert instance.ipv4_route_map_out == "rm-out-alias"


# =============================================================================
# Test: SwitchDetailsModel
# =============================================================================


def test_l3out_00100():
    """
    # Summary

    Verify SwitchDetailsModel requires switch_id and interface_name.

    ## Test

    - Construct with only required fields
    - Optional fields default to None

    ## Classes and Methods

    - SwitchDetailsModel.__init__()
    """
    with does_not_raise():
        instance = SwitchDetailsModel(
            switch_id="FDO12345678",
            interface_name="Ethernet1/1",
        )
    assert instance.switch_id == "FDO12345678"
    assert instance.interface_name == "Ethernet1/1"
    assert instance.interface_ipv4_address is None
    assert instance.interface_ipv6_address is None
    assert instance.routing_tag is None
    assert instance.interface_description is None
    assert instance.interface_admin_state is None
    assert instance.netflow is None
    assert instance.netflow_monitor is None


def test_l3out_00110():
    """
    # Summary

    Verify SwitchDetailsModel with all fields populated.

    ## Test

    - Construct with all fields
    - All values accessible

    ## Classes and Methods

    - SwitchDetailsModel.__init__()
    """
    with does_not_raise():
        instance = SwitchDetailsModel(
            switch_id="FDO12345678",
            interface_name="Ethernet1/1",
            interface_ipv4_address="10.0.0.1",
            interface_ipv6_address="2001:db8::1",
            routing_tag=12345,
            interface_description="uplink",
            interface_admin_state=True,
            netflow=True,
            netflow_monitor="mon1",
        )
    assert instance.switch_id == "FDO12345678"
    assert instance.interface_ipv4_address == "10.0.0.1"
    assert instance.interface_ipv6_address == "2001:db8::1"
    assert instance.routing_tag == 12345
    assert instance.interface_description == "uplink"
    assert instance.interface_admin_state is True
    assert instance.netflow is True
    assert instance.netflow_monitor == "mon1"


def test_l3out_00120():
    """
    # Summary

    Verify SwitchDetailsModel fails without required switch_id.

    ## Test

    - Construct without switch_id raises ValidationError

    ## Classes and Methods

    - SwitchDetailsModel.__init__()
    """
    with pytest.raises(ValidationError):
        SwitchDetailsModel(interface_name="Ethernet1/1")


@pytest.mark.parametrize("routing_tag", [0, 4294967295])
def test_l3out_00130(routing_tag):
    """Verify the complete unsigned 32-bit routing-tag range is accepted."""
    instance = SwitchDetailsModel(
        switch_id="FDO12345678",
        interface_name="Ethernet1/1",
        routing_tag=routing_tag,
    )
    assert instance.routing_tag == routing_tag
    assert instance.model_dump(by_alias=True, exclude_none=True)["routingTag"] == routing_tag


@pytest.mark.parametrize("routing_tag", [-1, 4294967296])
def test_l3out_00140(routing_tag):
    """Verify routing tags outside the unsigned 32-bit range are rejected."""
    with pytest.raises(ValidationError):
        SwitchDetailsModel(
            switch_id="FDO12345678",
            interface_name="Ethernet1/1",
            routing_tag=routing_tag,
        )


# =============================================================================
# Test: LinkModel
# =============================================================================


def test_l3out_00200():
    """
    # Summary

    Verify LinkModel defaults - all fields optional.

    ## Test

    - Instantiate with no arguments
    - All fields default to None

    ## Classes and Methods

    - LinkModel.__init__()
    """
    with does_not_raise():
        instance = LinkModel()
    assert instance.mtu is None
    assert instance.ipv4_mask_length is None
    assert instance.vlan_id is None
    assert instance.switch1_details is None
    assert instance.switch2_details is None


def test_l3out_00210():
    """
    # Summary

    Verify LinkModel with routed interface details.

    ## Test

    - Construct a routed link with switch details
    - Nested SwitchDetailsModel instances accessible

    ## Classes and Methods

    - LinkModel.__init__()
    """
    with does_not_raise():
        instance = LinkModel(
            mtu=9216,
            ipv4_mask_length=30,
            switch1_details=SwitchDetailsModel(
                switch_id="FDO12345678",
                interface_name="Ethernet1/1",
                interface_ipv4_address="10.0.0.1",
            ),
        )
    assert instance.mtu == 9216
    assert instance.ipv4_mask_length == 30
    assert instance.switch1_details.switch_id == "FDO12345678"


# =============================================================================
# Test: ConnectivityDetailsModel - unified vlan_id mapping
# =============================================================================


def test_l3out_00220():
    """
    # Summary

    Verify unified vlan_id maps to dot1qId for subInterface links.

    ## Test

    - Build subInterface connectivity with vlan_id
    - to_payload() emits dot1qId, not vlan_id/vlanId
    - to_config() keeps unified vlan_id

    ## Classes and Methods

    - ConnectivityDetailsModel.from_config()
    - ConnectivityDetailsModel.to_payload()
    """
    instance = ConnectivityDetailsModel.from_config({"routing_interface_type": "subInterface", "links": [{"vlan_id": 100, "mtu": 1500}]})
    payload_link = instance.to_payload()["links"][0]
    assert payload_link["dot1qId"] == 100
    assert "vlan_id" not in payload_link
    assert "vlanId" not in payload_link
    config_link = instance.to_config()["links"][0]
    assert config_link["vlan_id"] == 100


def test_l3out_00230():
    """
    # Summary

    Verify unified vlan_id maps to vlanId for svi links.

    ## Test

    - Build svi connectivity with vlan_id
    - to_payload() emits vlanId, not vlan_id/dot1qId
    - to_diff_dict() also uses the wire key

    ## Classes and Methods

    - ConnectivityDetailsModel.from_config()
    - ConnectivityDetailsModel.to_payload()
    - ConnectivityDetailsModel.to_diff_dict()
    """
    instance = ConnectivityDetailsModel.from_config({"routing_interface_type": "svi", "links": [{"vlan_id": 200}]})
    payload_link = instance.to_payload()["links"][0]
    assert payload_link["vlanId"] == 200
    assert "vlan_id" not in payload_link
    assert "dot1qId" not in payload_link
    assert instance.to_diff_dict()["links"][0]["vlanId"] == 200


def test_l3out_00240():
    """
    # Summary

    Verify ND wire keys (dot1qId/vlanId) are normalized to vlan_id on read.

    ## Test

    - from_response with dot1qId -> link.vlan_id populated
    - from_response with vlanId -> link.vlan_id populated

    ## Classes and Methods

    - ConnectivityDetailsModel.from_response()
    """
    sub = ConnectivityDetailsModel.from_response({"routingInterfaceType": "subInterface", "links": [{"dot1qId": 100, "mtu": 1500}]})
    assert sub.links[0].vlan_id == 100
    svi = ConnectivityDetailsModel.from_response({"routingInterfaceType": "svi", "links": [{"vlanId": 200}]})
    assert svi.links[0].vlan_id == 200


def test_l3out_00250():
    """
    # Summary

    Verify vlan_id range validation differs per interface type.

    ## Test

    - subInterface accepts vlan_id=1 (range 1-4094)
    - svi rejects vlan_id=1 (range 2-4094)
    - svi/subInterface require vlan_id when links present

    ## Classes and Methods

    - ConnectivityDetailsModel.validate_connectivity_type_requirements()
    """
    with does_not_raise():
        ConnectivityDetailsModel.from_config({"routing_interface_type": "subInterface", "links": [{"vlan_id": 1}]})
    with pytest.raises(ValueError, match="between 2 and 4094"):
        ConnectivityDetailsModel.from_config({"routing_interface_type": "svi", "links": [{"vlan_id": 1}]})
    with pytest.raises(ValueError, match="'vlan_id' is required"):
        ConnectivityDetailsModel.from_config({"routing_interface_type": "svi", "links": [{"mtu": 1500}]})


# =============================================================================
# Test: StaticRouteModel
# =============================================================================


def test_l3out_00300():
    """
    # Summary

    Verify StaticRouteModel requires all mandatory fields.

    ## Test

    - Construct with required fields only
    - Optional fields default to None

    ## Classes and Methods

    - StaticRouteModel.__init__()
    """
    with does_not_raise():
        instance = StaticRouteModel(
            ip_version="ipv4",
            ip_prefix="0.0.0.0/0",
            next_hop="192.168.100.254",
            switch_ids=["FDO12345678"],
        )
    assert instance.ip_version == "ipv4"
    assert instance.ip_prefix == "0.0.0.0/0"
    assert instance.next_hop == "192.168.100.254"
    assert instance.switch_ids == ["FDO12345678"]
    assert instance.route_preference is None
    assert instance.tag is None


def test_l3out_00310():
    """
    # Summary

    Verify StaticRouteModel fails without required ip_prefix.

    ## Test

    - Construct without ip_prefix raises ValidationError

    ## Classes and Methods

    - StaticRouteModel.__init__()
    """
    with pytest.raises(ValidationError):
        StaticRouteModel(
            ip_version="ipv4",
            next_hop="192.168.100.254",
            switch_ids=["FDO12345678"],
        )


# =============================================================================
# Test: RoutingDetailsModel
# =============================================================================


def test_l3out_00400():
    """
    # Summary

    Verify RoutingDetailsModel with BGP protocol.

    ## Test

    - Construct with routing_protocol=bgp and BGP-specific fields
    - Static routing fields remain None

    ## Classes and Methods

    - RoutingDetailsModel.__init__()
    """
    with does_not_raise():
        instance = RoutingDetailsModel(
            routing_protocol="bgp",
            bgp=BgpRoutingModel(
                bfd=True,
                hold_interval=180,
                keep_alive_interval=60,
                fabric1_details=FabricBgpDetailsModel(
                    advertise_default_route=True,
                ),
            ),
        )
    assert instance.routing_protocol == "bgp"
    assert instance.bgp.bfd is True
    assert instance.bgp.hold_interval == 180
    assert instance.bgp.fabric1_details.advertise_default_route is True
    assert instance.static is None


def test_l3out_00410():
    """
    # Summary

    Verify RoutingDetailsModel with static protocol.

    ## Test

    - Construct with routing_protocol=static and static routes
    - BGP fields remain None

    ## Classes and Methods

    - RoutingDetailsModel.__init__()
    """
    with does_not_raise():
        instance = RoutingDetailsModel(
            routing_protocol="static",
            static=StaticRoutingModel(
                fabric1_static_routes=[
                    StaticRouteModel(
                        ip_version="ipv4",
                        ip_prefix="0.0.0.0/0",
                        next_hop="192.168.100.254",
                        switch_ids=["FDO12345678"],
                    )
                ],
            ),
        )
    assert instance.routing_protocol == "static"
    assert len(instance.static.fabric1_static_routes) == 1
    assert instance.static.fabric1_static_routes[0].next_hop == "192.168.100.254"
    assert instance.bgp is None


def test_l3out_00420():
    """
    # Summary

    Verify RoutingDetailsModel regroups a flat ND wire response into nested bgp.

    ## Test

    - Validate a flat camelCase ND response (BGP fields directly under
      routingDetails)
    - The before-validator collects them into the nested bgp dict
    - static remains None

    ## Classes and Methods

    - RoutingDetailsModel._group_wire_fields()
    """
    with does_not_raise():
        instance = RoutingDetailsModel.model_validate(
            {
                "routingProtocol": "bgp",
                "bfd": True,
                "holdInterval": 180,
                "fabric1Details": {"localAsn": "65001"},
            }
        )
    assert instance.routing_protocol == "bgp"
    assert instance.bgp is not None
    assert instance.bgp.bfd is True
    assert instance.bgp.hold_interval == 180
    assert instance.bgp.fabric1_details.local_asn == "65001"
    assert instance.static is None


def test_l3out_00430():
    """
    # Summary

    Verify RoutingDetailsModel flattens nested bgp back to the ND wire layout on
    payload/diff serialization while preserving the nested layout for config.

    ## Test

    - Construct from nested config input
    - Payload serialization hoists bgp fields flat under routingDetails
    - Config serialization keeps the nested bgp dict

    ## Classes and Methods

    - RoutingDetailsModel._flatten_wire()
    """
    instance = RoutingDetailsModel.model_validate(
        {
            "routing_protocol": "bgp",
            "bgp": {"bfd": True, "hold_interval": 180, "fabric1_details": {"local_asn": "65001"}},
        }
    )

    # Payload (wire) layout: bgp fields hoisted flat, no nested bgp key.
    payload = instance.model_dump(by_alias=True, exclude_none=True, context={"mode": "payload"})
    assert "bgp" not in payload
    assert payload["bfd"] is True
    assert payload["holdInterval"] == 180
    assert payload["fabric1Details"]["localAsn"] == "65001"

    # Config layout: nested bgp dict preserved.
    config = instance.model_dump(exclude_none=True, context={"mode": "config"})
    assert "bgp" in config
    assert config["bgp"]["bfd"] is True
    assert config["bgp"]["fabric1_details"]["local_asn"] == "65001"


def test_l3out_00440():
    """
    # Summary

    Verify a flat ND response round-trips to a nested config and back to an
    identical flat payload (idempotency for the wire layout).

    ## Test

    - Validate a flat ND response
    - Re-serialize to payload
    - Payload matches the original flat wire fields

    ## Classes and Methods

    - RoutingDetailsModel._group_wire_fields()
    - RoutingDetailsModel._flatten_wire()
    """
    wire = {
        "routingProtocol": "static",
        "fabric1StaticRoutes": [
            {
                "ipVersion": "ipv4",
                "ipPrefix": "0.0.0.0/0",
                "nextHop": "192.168.100.254",
                "switchIds": ["FDO12345678"],
            }
        ],
    }
    instance = RoutingDetailsModel.model_validate(wire)
    payload = instance.model_dump(by_alias=True, exclude_none=True, context={"mode": "payload"})
    assert "static" not in payload
    assert payload["routingProtocol"] == "static"
    assert payload["fabric1StaticRoutes"][0]["nextHop"] == "192.168.100.254"
    assert payload["fabric1StaticRoutes"][0]["switchIds"] == ["FDO12345678"]


# =============================================================================
# Test: FabricBgpDetailsModel
# =============================================================================


def test_l3out_00500():
    """
    # Summary

    Verify FabricBgpDetailsModel defaults.

    ## Test

    - Instantiate with no arguments
    - All fields default to None

    ## Classes and Methods

    - FabricBgpDetailsModel.__init__()
    """
    with does_not_raise():
        instance = FabricBgpDetailsModel()
    assert instance.local_asn is None
    assert instance.ipv4_peering_details is None
    assert instance.ipv6_peering_details is None
    assert instance.advertise_host_routes is None
    assert instance.advertise_default_route is None
    assert instance.auth_key is None


def test_l3out_00510():
    """
    # Summary

    Verify FabricBgpDetailsModel with nested peering details.

    ## Test

    - Construct with ipv4 and ipv6 peering details
    - Nested models accessible

    ## Classes and Methods

    - FabricBgpDetailsModel.__init__()
    """
    with does_not_raise():
        instance = FabricBgpDetailsModel(
            advertise_default_route=True,
            ipv4_peering_details=Ipv4PeeringModel(
                ipv4_route_map_in="rm-in",
                ipv4_route_map_out="rm-out",
            ),
            ipv6_peering_details=Ipv6PeeringModel(
                ipv6_route_map_in="rm6-in",
                ipv6_route_map_out="rm6-out",
            ),
        )
    assert instance.advertise_default_route is True
    assert instance.ipv4_peering_details.ipv4_route_map_in == "rm-in"
    assert instance.ipv6_peering_details.ipv6_route_map_out == "rm6-out"


# =============================================================================
# Test: L3OutModel - Basic Construction
# =============================================================================


def test_l3out_00600():
    """
    # Summary

    Verify L3OutModel requires name field.

    ## Test

    - Construct with only name
    - All optional fields default to None

    ## Classes and Methods

    - L3OutModel.__init__()
    """
    with does_not_raise():
        instance = L3OutModel(name="test-l3out")
    assert instance.name == "test-l3out"
    assert instance.fabric1_name is None
    assert instance.fabric2_name is None
    assert instance.vrf1_name is None
    assert instance.vrf2_name is None
    assert instance.configured_fabrics is None
    assert instance.ip_version is None
    assert instance.connectivity_details is None
    assert instance.routing_details is None
    assert instance.attach is None


def test_l3out_00610():
    """
    # Summary

    Verify L3OutModel fails without name.

    ## Test

    - Construct without name raises ValidationError

    ## Classes and Methods

    - L3OutModel.__init__()
    """
    with pytest.raises(ValidationError):
        L3OutModel()


def test_l3out_00620():
    """
    # Summary

    Verify L3OutModel construction from snake_case Ansible config.

    ## Test

    - Construct from SAMPLE_ANSIBLE_CONFIG
    - All fields accessible by Python names
    - Nested models constructed correctly

    ## Classes and Methods

    - L3OutModel.__init__()
    """
    with does_not_raise():
        instance = L3OutModel(**SAMPLE_ANSIBLE_CONFIG)
    assert instance.name == "test-l3out"
    assert instance.fabric1_name == "DC1-Fabric"
    assert instance.fabric2_name == "External-Fabric"
    assert instance.vrf1_name == "production"
    assert instance.vrf2_name == "external"
    assert instance.configured_fabrics == "both"
    assert instance.ip_version == "ipv4"
    assert instance.connectivity_details.routing_interface_type == "routed"
    assert len(instance.connectivity_details.links) == 1
    assert instance.connectivity_details.links[0].mtu == 9216
    assert instance.connectivity_details.links[0].switch1_details.switch_id == "FDO12345678"
    assert instance.routing_details.routing_protocol == "bgp"
    assert instance.routing_details.bgp.bfd is True
    assert instance.routing_details.bgp.fabric1_details.advertise_default_route is True
    assert instance.routing_details.bgp.fabric1_details.ipv4_peering_details.ipv4_route_map_in == "rm-in"


def test_l3out_00630():
    """
    # Summary

    Verify L3OutModel construction from camelCase API response.

    ## Test

    - Construct from SAMPLE_API_RESPONSE using model_validate(by_alias=True)
    - All fields accessible by Python names

    ## Classes and Methods

    - L3OutModel.model_validate()
    """
    with does_not_raise():
        instance = L3OutModel.model_validate(SAMPLE_API_RESPONSE)
    assert instance.name == "test-l3out"
    assert instance.fabric1_name == "DC1-Fabric"
    assert instance.connectivity_details.routing_interface_type == "routed"
    assert instance.routing_details.bgp.hold_interval == 180


# =============================================================================
# Test: L3OutModel - Identifier
# =============================================================================


def test_l3out_00700():
    """
    # Summary

    Verify get_identifier_value returns name (single strategy).

    ## Test

    - L3OutModel with name returns name string
    - identifier_strategy is "single"

    ## Classes and Methods

    - L3OutModel.get_identifier_value()
    """
    instance = L3OutModel(name="my-l3out")
    assert instance.get_identifier_value() == "my-l3out"
    assert L3OutModel.identifier_strategy == "single"
    assert L3OutModel.identifiers == ["name"]


# =============================================================================
# Test: L3OutModel - Serialization
# =============================================================================


def test_l3out_00800():
    """
    # Summary

    Verify to_payload produces camelCase keys and excludes attach.

    ## Test

    - Construct model with attach=True
    - to_payload() output uses camelCase keys
    - attach field is excluded from payload

    ## Classes and Methods

    - L3OutModel.to_payload()
    """
    config = copy.deepcopy(SAMPLE_ANSIBLE_CONFIG)
    config["attach"] = True
    instance = L3OutModel(**config)

    payload = instance.to_payload()
    assert "name" in payload
    assert "fabric1Name" in payload
    assert "connectivityDetails" in payload
    assert "routingDetails" in payload
    links = payload["connectivityDetails"]["links"]
    assert links[0]["switch1Details"]["routingTag"] == 12345
    assert links[0]["switch2Details"]["routingTag"] == 54321
    # attach must be excluded
    assert "attach" not in payload


def test_l3out_00810():
    """
    # Summary

    Verify to_config produces snake_case keys.

    ## Test

    - Construct model from API response
    - to_config() output uses snake_case keys

    ## Classes and Methods

    - L3OutModel.to_config()
    """
    instance = L3OutModel.from_response(SAMPLE_API_RESPONSE)
    config = instance.to_config()
    assert "name" in config
    assert "fabric1_name" in config
    assert "connectivity_details" in config
    assert "routing_details" in config
    # Verify nested keys are snake_case
    assert "routing_interface_type" in config["connectivity_details"]
    links = config["connectivity_details"]["links"]
    assert links[0]["switch1_details"]["routing_tag"] == 12345
    assert links[0]["switch2_details"]["routing_tag"] == 54321


def test_l3out_00820():
    """
    # Summary

    Verify from_response -> to_payload round-trip preserves data.

    ## Test

    - Create from API response
    - Convert to payload
    - All key API fields present with correct values

    ## Classes and Methods

    - L3OutModel.from_response()
    - L3OutModel.to_payload()
    """
    instance = L3OutModel.from_response(SAMPLE_API_RESPONSE)
    payload = instance.to_payload()

    assert payload["name"] == "test-l3out"
    assert payload["fabric1Name"] == "DC1-Fabric"
    assert payload["configuredFabrics"] == "both"
    assert payload["connectivityDetails"]["routingInterfaceType"] == "routed"
    links = payload["connectivityDetails"]["links"]
    assert links[0]["switch1Details"]["routingTag"] == 12345
    assert links[0]["switch2Details"]["routingTag"] == 54321
    assert payload["routingDetails"]["routingProtocol"] == "bgp"
    assert payload["routingDetails"]["holdInterval"] == 180
    assert payload["routingDetails"]["fabric1Details"]["ipv4PeeringDetails"]["ipv4RouteMapIn"] == "rm-in"


def test_l3out_00830():
    """
    # Summary

    Verify from_config -> to_config round-trip preserves data.

    ## Test

    - Create from Ansible config
    - Convert back to config
    - All key fields present with correct values

    ## Classes and Methods

    - L3OutModel.from_config()
    - L3OutModel.to_config()
    """
    instance = L3OutModel.from_config(SAMPLE_ANSIBLE_CONFIG)
    config = instance.to_config()

    assert config["name"] == "test-l3out"
    assert config["fabric1_name"] == "DC1-Fabric"
    assert config["configured_fabrics"] == "both"
    assert config["connectivity_details"]["routing_interface_type"] == "routed"
    links = config["connectivity_details"]["links"]
    assert links[0]["switch1_details"]["routing_tag"] == 12345
    assert links[0]["switch2_details"]["routing_tag"] == 54321
    assert config["routing_details"]["routing_protocol"] == "bgp"


# =============================================================================
# Test: L3OutModel - Diff
# =============================================================================


def test_l3out_00900():
    """
    # Summary

    Verify get_diff returns False when models are identical.

    ## Test

    - Create two identical models
    - get_diff returns False (no difference)

    ## Classes and Methods

    - L3OutModel.get_diff()
    """
    instance_a = L3OutModel(**SAMPLE_ANSIBLE_CONFIG)
    instance_b = L3OutModel(**SAMPLE_ANSIBLE_CONFIG)

    # get_diff returns True when other is a subset (no diff), False when there IS a diff
    assert instance_a.get_diff(instance_b) is True


def test_l3out_00910():
    """
    # Summary

    Verify get_diff detects differences.

    ## Test

    - Create two models with different hold_interval
    - get_diff returns True (difference found)

    ## Classes and Methods

    - L3OutModel.get_diff()
    """
    config_a = copy.deepcopy(SAMPLE_ANSIBLE_CONFIG)
    config_b = copy.deepcopy(SAMPLE_ANSIBLE_CONFIG)
    config_b["routing_details"]["bgp"]["hold_interval"] = 240

    instance_a = L3OutModel(**config_a)
    instance_b = L3OutModel(**config_b)

    # instance_b is NOT a subset of instance_a because hold_interval differs
    assert instance_a.get_diff(instance_b) is False


def test_l3out_00920():
    """
    # Summary

    Verify attach is excluded from diff comparison.

    ## Test

    - Create two models identical except for attach field
    - get_diff returns True (no difference - attach excluded)

    ## Classes and Methods

    - L3OutModel.get_diff()
    - L3OutModel.exclude_from_diff
    """
    config_a = copy.deepcopy(SAMPLE_ANSIBLE_CONFIG)
    config_a["attach"] = True
    config_b = copy.deepcopy(SAMPLE_ANSIBLE_CONFIG)
    config_b["attach"] = False

    instance_a = L3OutModel(**config_a)
    instance_b = L3OutModel(**config_b)

    assert instance_a.get_diff(instance_b) is True


@pytest.mark.parametrize("changed_property", ["none", "routing", "connectivity", "fabric"])
def test_l3out_planner_detects_config_changes_with_unchanged_attachment(changed_property):
    before_config = copy.deepcopy(SAMPLE_ANSIBLE_CONFIG)
    before_config["attach"] = True
    proposed_config = copy.deepcopy(before_config)
    if changed_property == "routing":
        proposed_config["routing_details"]["bgp"]["hold_interval"] = 240
    elif changed_property == "connectivity":
        proposed_config["connectivity_details"]["links"][0]["mtu"] = 1500
    elif changed_property == "fabric":
        proposed_config["fabric1_name"] = "another-fabric"

    before = NDConfigCollection(L3OutModel, [L3OutModel(**before_config)])
    proposed = NDConfigCollection(L3OutModel, [L3OutModel(**proposed_config)])
    plan = NDStatePlanner.plan(state="merged", before=before, proposed=proposed)

    assert plan.changed is (changed_property != "none")


# =============================================================================
# Test: L3OutModel - Merge
# =============================================================================


def test_l3out_01000():
    """
    # Summary

    Verify merge updates explicitly set fields only.

    ## Test

    - Create base model with full config
    - Create update model with only hold_interval changed
    - Merge updates hold_interval without clearing other fields

    ## Classes and Methods

    - L3OutModel.merge()
    """
    base = L3OutModel(**SAMPLE_ANSIBLE_CONFIG)
    update = L3OutModel(
        name="test-l3out",
        routing_details=RoutingDetailsModel(
            routing_protocol="bgp",
            bgp=BgpRoutingModel(
                hold_interval=240,
            ),
        ),
    )

    base.merge(update)
    assert base.routing_details.bgp.hold_interval == 240
    # Other fields should be preserved
    assert base.fabric1_name == "DC1-Fabric"
    assert base.configured_fabrics == "both"


# =============================================================================
# Test: L3OutModel - ClassVar Configuration
# =============================================================================


def test_l3out_01100():
    """
    # Summary

    Verify ClassVar configuration for payload exclusion and diff exclusion.

    ## Test

    - payload_exclude_fields contains "attach"
    - exclude_from_diff contains "attach"

    ## Classes and Methods

    - L3OutModel class attributes
    """
    assert "attach" in L3OutModel.payload_exclude_fields
    assert "attach" in L3OutModel.exclude_from_diff


# =============================================================================
# Test: L3OutModel - get_argument_spec
# =============================================================================


def test_l3out_01200():
    """
    # Summary

    Verify get_argument_spec returns valid Ansible argument specification.

    ## Test

    - Returns dict with fabric_name, state, config keys
    - state has correct choices (merged, replaced, deleted, gathered)
    - config is an optional list of dicts with l3out_spec options
    - Nested specs have required fields marked

    ## Classes and Methods

    - L3OutModel.get_argument_spec()
    """
    spec = L3OutModel.get_argument_spec()

    # Top-level keys
    assert "fabric_name" in spec
    assert spec["fabric_name"]["required"] is True
    assert "state" in spec
    assert spec["state"]["default"] == "merged"
    assert set(spec["state"]["choices"]) == {"merged", "replaced", "deleted", "gathered"}
    assert "config" in spec
    assert spec["config"]["type"] == "list"
    assert spec["config"]["elements"] == "dict"
    assert spec["config"]["required"] is False

    # L3Out item spec
    l3out_opts = spec["config"]["options"]
    assert l3out_opts["name"]["required"] is True
    assert "attach" in l3out_opts
    assert "connectivity_details" in l3out_opts
    assert "routing_details" in l3out_opts

    # Connectivity details nested spec
    conn_opts = l3out_opts["connectivity_details"]["options"]
    assert conn_opts["routing_interface_type"]["required"] is True
    assert set(conn_opts["routing_interface_type"]["choices"]) == {"routed", "subInterface", "svi"}
    link_opts = conn_opts["links"]["options"]
    for side in ("switch1_details", "switch2_details"):
        assert link_opts[side]["options"]["routing_tag"] == {"type": "int"}

    # Routing details nested spec
    routing_opts = l3out_opts["routing_details"]["options"]
    assert routing_opts["routing_protocol"]["required"] is True
    assert set(routing_opts["routing_protocol"]["choices"]) == {"static", "bgp"}

    # bgp and static are mutually-exclusive sub-dicts selected by routing_protocol
    assert "bgp" in routing_opts
    assert "static" in routing_opts
    assert ("bgp", "static") in l3out_opts["routing_details"]["mutually_exclusive"]
    required_if = l3out_opts["routing_details"]["required_if"]
    assert ("routing_protocol", "bgp", ("bgp",)) in required_if
    assert ("routing_protocol", "static", ("static",)) in required_if

    # auth_key has no_log (now nested under bgp.fabric1_details)
    fabric_details_opts = routing_opts["bgp"]["options"]["fabric1_details"]["options"]
    assert fabric_details_opts["auth_key"]["no_log"] is True


# =============================================================================
# auth_key SecretStr regression tests
# =============================================================================


class TestAuthKeySecretHandling:
    """Regression tests: auth_key must not leak in diff, before/after, or config output."""

    AUTH_KEY_PLAINTEXT = "SuperSecretBGPKey123"
    AUTH_KEY_MASKED = "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"

    def _build_model_with_auth_key(self):
        """Create an L3OutModel with auth_key set in routing_details."""
        return L3OutModel.from_config(
            {
                "name": "test-secret-l3out",
                "fabric1_name": "Fabric1",
                "fabric2_name": "Fabric2",
                "vrf1_name": "vrf1",
                "vrf2_name": "vrf2",
                "configured_fabrics": "both",
                "ip_version": "ipv4",
                "connectivity_details": {
                    "routing_interface_type": "routed",
                },
                "routing_details": {
                    "routing_protocol": "bgp",
                    "bgp": {
                        "fabric1_details": {
                            "local_asn": "65001",
                            "auth_key": self.AUTH_KEY_PLAINTEXT,
                            "auth_key_encryption_type": "type7",
                        },
                    },
                },
            }
        )

    def test_auth_key_masked_in_to_config(self):
        """auth_key must be masked in to_config() (before/after output)."""
        model = self._build_model_with_auth_key()
        config = model.to_config()

        auth_key_value = config["routing_details"]["bgp"]["fabric1_details"]["auth_key"]
        assert auth_key_value == self.AUTH_KEY_MASKED
        assert self.AUTH_KEY_PLAINTEXT not in str(config)

    def test_auth_key_masked_in_to_diff_dict(self):
        """auth_key must be plaintext in to_diff_dict() for accurate change detection."""
        model = self._build_model_with_auth_key()
        diff_dict = model.to_diff_dict()

        auth_key_value = diff_dict["routingDetails"]["fabric1Details"]["authKey"]
        assert auth_key_value == self.AUTH_KEY_PLAINTEXT

    def test_auth_key_plaintext_in_to_payload(self):
        """auth_key must be plaintext in to_payload() (sent to API)."""
        model = self._build_model_with_auth_key()
        payload = model.to_payload()

        auth_key_value = payload["routingDetails"]["fabric1Details"]["authKey"]
        assert auth_key_value == self.AUTH_KEY_PLAINTEXT

    def test_auth_key_diff_ignores_different_values(self):
        """Two models with different auth_key values must be detected as different."""
        model_a = self._build_model_with_auth_key()

        model_b = L3OutModel.from_config(
            {
                "name": "test-secret-l3out",
                "fabric1_name": "Fabric1",
                "fabric2_name": "Fabric2",
                "vrf1_name": "vrf1",
                "vrf2_name": "vrf2",
                "configured_fabrics": "both",
                "ip_version": "ipv4",
                "connectivity_details": {
                    "routing_interface_type": "routed",
                },
                "routing_details": {
                    "routing_protocol": "bgp",
                    "bgp": {
                        "fabric1_details": {
                            "local_asn": "65001",
                            "auth_key": "DifferentSecretKey456",
                            "auth_key_encryption_type": "type7",
                        },
                    },
                },
            }
        )

        # Diff dicts should show different plaintext values for comparison
        diff_a = model_a.to_diff_dict()
        diff_b = model_b.to_diff_dict()
        assert diff_a["routingDetails"]["fabric1Details"]["authKey"] != diff_b["routingDetails"]["fabric1Details"]["authKey"]

        # get_diff should detect a change (different auth_key values)
        assert model_a.get_diff(model_b) is False

    def test_auth_key_absent_when_none(self):
        """auth_key must not appear in output when not set."""
        model = L3OutModel.from_config(
            {
                "name": "test-no-auth",
                "fabric1_name": "Fabric1",
                "fabric2_name": "Fabric2",
                "vrf1_name": "vrf1",
                "vrf2_name": "vrf2",
                "configured_fabrics": "both",
                "ip_version": "ipv4",
                "connectivity_details": {
                    "routing_interface_type": "routed",
                },
                "routing_details": {
                    "routing_protocol": "bgp",
                    "bgp": {
                        "fabric1_details": {
                            "local_asn": "65001",
                        },
                    },
                },
            }
        )

        config = model.to_config()
        assert "auth_key" not in config["routing_details"]["bgp"]["fabric1_details"]

        payload = model.to_payload()
        assert "authKey" not in payload["routingDetails"]["fabric1Details"]

    def test_gathered_config_retains_attach_and_masks_auth_key(self):
        """
        Gathered output keeps fields supported by the module argspec while
        preserving the existing secret masking behavior.
        """
        model = self._build_model_with_auth_key()
        model.attach = True

        gathered = model.to_gathered_config()

        assert gathered["attach"] is True
        assert gathered["routing_details"]["bgp"]["fabric1_details"]["auth_key"] == self.AUTH_KEY_MASKED
        assert self.AUTH_KEY_PLAINTEXT not in str(gathered)
