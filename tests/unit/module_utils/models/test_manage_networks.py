# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Unit tests for ND Manage network Pydantic models."""

from __future__ import annotations

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import (
    ValidationError,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import NDConfigCollection
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_networks.network_actions_models import (
    MulticastIpResponseModel,
    NetworkRemoveRequestModel,
    NetworkStretchPayloadModel,
    NetworkSwitchesListModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_networks.config_models import (
    PARENT_CHILD_ONLY_NETWORK_FIELDS,
    NetworkChildConfigModel,
    NetworkConfigModel,
    NetworkInterfaceConfigModel,
    NetworkParentConfigModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_networks.enums import (
    NetworkAttachmentMode,
    PublicNetworkAttachmentMode,
    api_network_attachment_mode,
    public_network_attachment_mode,
    public_vlan_network_type,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_networks.network_attachment_models import (
    AccessInterfaceModel,
    NetworkAttachDetachPayloadModel,
    NetworkAttachmentDetailModel,
    NetworkAttachmentInterfaceModel,
    NetworkAttachmentModel,
    NetworkAttachmentQueryResponseModel,
    NetworkAttachmentValidateInterfaceModel,
    NetworkAttachmentValidateInterfacesPayloadModel,
    SingleMappingModel,
    TrunkInterfaceModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_networks.network_data_models import (
    AimlRoutedNetworkModel,
    AimlVxlanEbgpNetworkModel,
    AimlVxlanIbgpNetworkModel,
    ClassicLanEnhancedNetworkModel,
    ClassicOrRoutedL2DataModel,
    ClassicOrRoutedL3DataModel,
    CustomNetworkModel,
    DefaultL2DataModel,
    DefaultL2FabricDataModel,
    DefaultL3DataModel,
    ExternalConnectivityNetworkModel,
    ExternalL2DataModel,
    NetworkBaseModel,
    NetworkCreateRequestModel,
    NetworkListResponseModel,
    NetworkPreInformationResponseModel,
    RoutedNetworkModel,
    VxlanCampusNetworkModel,
    VxlanEbgpNetworkModel,
    VxlanIbgpNetworkModel,
    VxlanL3FabricDataModel,
    VxlanNetworkModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_networks.validators import (
    NetworkValidators,
)


@pytest.mark.parametrize(
    "mode,version,expected",
    [
        (None, None, None),
        (PublicNetworkAttachmentMode.PVLAN_HOST, None, "host"),
        (PublicNetworkAttachmentMode.PVLAN_HOST, "4.2.1", "host"),
        (PublicNetworkAttachmentMode.PVLAN_HOST, "4.3.1", "pvlanHost"),
        (PublicNetworkAttachmentMode.PVLAN_HOST, "invalid", "host"),
        (PublicNetworkAttachmentMode.PVLAN_HOST, "4", "host"),
        (NetworkAttachmentMode.TRUNK, "4.3.1", "trunk"),
    ],
)
def test_attachment_mode_uses_versioned_wire_spelling(mode, version, expected):
    assert api_network_attachment_mode(mode, version) == expected
    assert public_network_attachment_mode(mode) == (None if mode is None else mode.value if mode == NetworkAttachmentMode.TRUNK else "pvlan_host")


def test_public_vlan_network_type_preserves_missing_value():
    assert public_vlan_network_type(None) is None


@pytest.mark.parametrize(
    "model_cls,config,error",
    [
        (NetworkInterfaceConfigModel, {"interface_range": "Ethernet1/1", "mapping_type": "invalid"}, "mapping_type must be one of"),
        (NetworkChildConfigModel, {"fabric_name": "site1", "l2_fabric_data": {}}, "l2_fabric_data is not supported"),
        (NetworkChildConfigModel, {"fabric_name": "site1", "vlan_name": "CHILD_VLAN"}, "Extra inputs are not permitted"),
        (NetworkChildConfigModel, {"fabric_name": "site1", "vlanName": "CHILD_VLAN"}, "Extra inputs are not permitted"),
        (
            NetworkParentConfigModel,
            {"network_name": "N", "network_mode": "layer2", "child_fabric_config": [{"fabric_name": "site1", "vlan_name": "CHILD_VLAN"}]},
            "Extra inputs are not permitted",
        ),
        (NetworkConfigModel, {"network_name": "N", "network_mode": "layer2", "primary_network_id": 10}, "normal networks do not use primary_network_id"),
        (
            NetworkConfigModel,
            {"network_name": "N", "network_mode": "layer2", "vlan_network_type": "primary", "primary_network_id": 10},
            "privatePrimary networks do not use primary_network_id",
        ),
        (
            NetworkParentConfigModel,
            {
                "network_name": "N",
                "network_mode": "layer2",
                "child_fabric_config": [{"fabric_name": "site1", "interface_netflow_monitor": "MON", "netflow_enable": True}],
            },
            "interface_netflow_monitor is not valid for layer2",
        ),
    ],
)
def test_network_public_models_reject_cross_field_conflicts(model_cls, config, error):
    with pytest.raises(ValidationError, match=error):
        model_cls.from_config(config)


def test_network_optional_fields_preserve_explicit_none_and_empty_child_monitor():
    model = NetworkConfigModel(networkName="N", networkType=None, vlanNetworkType=None)
    child = NetworkChildConfigModel(fabric_name="site1", vlan_netflow_monitor="", interface_netflow_monitor="")
    assert model.network_type is None
    assert model.vlan_network_type is None
    assert child.vlan_netflow_monitor is None
    assert child.interface_netflow_monitor is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("x_connect", False),
        ("multicast_group_address", "239.1.1.53"),
    ],
)
def test_network_child_accepts_fabric_instance_values(field, value):
    child = NetworkChildConfigModel.from_config({"fabric_name": "site1", field: value})
    assert child.to_config(exclude_unset=True)[field] == value


@pytest.mark.parametrize(
    "field,value",
    [
        ("gateway_ipv4_address", "192.0.2.1/24"),
        ("gateway_ipv6_address", "2001:db8::1/64"),
        ("secondary_gateway_ipv6_collection", ["2001:db8::2/64"]),
        ("vlan_intf_desc", "Child SVI"),
        ("mtu", 9000),
        ("routing_tag", 77),
        ("route_target_both", True),
        ("route_target_both", False),
    ],
)
def test_network_child_rejects_parent_owned_fields(field, value):
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        NetworkChildConfigModel.from_config({"fabric_name": "site1", field: value})


@pytest.mark.parametrize("field", ["ds_vni", "dsVni"])
def test_downstream_vni_is_not_a_public_network_config_field(field):
    config = {"network_name": "BLUE_NET", "network_mode": "layer2", field: 901031}
    assert "ds_vni" not in NetworkConfigModel.from_config(config).to_config(exclude_unset=True)
    assert "ds_vni" not in NetworkParentConfigModel.from_config(config).to_config(exclude_unset=True)
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        NetworkChildConfigModel.from_config({"fabric_name": "site1", field: 901031})


@pytest.mark.parametrize("field", ["arp_suppression", "arpSuppression"])
def test_network_child_rejects_parent_owned_arp_suppression(field):
    with pytest.raises(ValidationError, match="arp_suppression is parent-owned"):
        NetworkChildConfigModel.from_config({"fabric_name": "site1", field: True})


@pytest.mark.parametrize(
    "network_mode,vrf_name,field,value",
    [
        ("layer3", "BLUE", "x_connect", True),
    ],
)
def test_network_parent_rejects_child_override_in_incompatible_mode(network_mode, vrf_name, field, value):
    with pytest.raises(ValidationError, match="child_fabric_config"):
        NetworkParentConfigModel.from_config(
            {
                "network_name": "N",
                "network_mode": network_mode,
                "vrf_name": vrf_name,
                "child_fabric_config": [{"fabric_name": "site1", field: value}],
            }
        )


@pytest.mark.parametrize(
    "parent_feature,child_field,value",
    [
        ("netflow_enable", "vlan_netflow_monitor", "VLAN_MON"),
        ("netflow_enable", "interface_netflow_monitor", "INTF_MON"),
    ],
)
def test_network_child_dependencies_require_child_enablement(parent_feature, child_field, value):
    config = {
        "network_name": "N",
        "network_mode": "layer3",
        "vrf_name": "BLUE",
        "child_fabric_config": [{"fabric_name": "site1", child_field: value}],
    }
    with pytest.raises(ValidationError, match="requires netflow_enable=true on the child"):
        NetworkParentConfigModel.from_config(config)
    config["child_fabric_config"][0][parent_feature] = True
    model = NetworkParentConfigModel.from_config(config)
    child = model.to_config(exclude_unset=True)["child_fabric_config"][0]
    assert child[parent_feature] is True
    assert child[child_field] == value


@pytest.mark.parametrize(
    "field,value",
    [
        ("x_connect", False),
        ("xConnect", False),
        ("multicast_group_address", "239.1.1.53"),
        ("multicastGroup", "239.1.1.53"),
        ("dhcp_servers", [{"server_address": "192.0.2.10"}]),
        ("dhcpServers", [{"serverAddress": "192.0.2.10"}]),
        ("loopback_id", 101),
        ("loopbackId", 101),
        ("trm_enable", True),
        ("trmEnable", False),
        ("igmp_version", 3),
        ("igmpVersion", 3),
        ("ipv6_trm", True),
        ("ipv6Trm", False),
        ("netflow_enable", False),
        ("netflowEnable", False),
        ("vlan_netflow_monitor", "VLAN_MON"),
        ("l2NetflowMonitor", "VLAN_MON"),
        ("interface_netflow_monitor", "INT_MON"),
        ("l3NetflowMonitor", "INT_MON"),
        ("gateway_on_border", False),
        ("gatewayOnBorder", False),
    ],
)
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged", "gathered", "deleted"])
@pytest.mark.parametrize("fabric_type", ["multisite_parent", "multicluster_parent"])
def test_parent_network_validates_child_only_top_level_options(field, value, state, fabric_type):
    input_config = {"network_name": "N", "network_mode": "layer3", "vrf_name": "BLUE", field: value}
    context = {"state": state, "fabric_type": fabric_type}
    if state in ("gathered", "deleted"):
        model = NetworkParentConfigModel.from_config(input_config, context=context)
        assert model.to_config(exclude_unset=True) == {"network_name": "N", "network_mode": "layer3", "vrf_name": "BLUE"}
    else:
        with pytest.raises(ValidationError, match="must be set under child_fabric_config"):
            NetworkParentConfigModel.from_config(input_config, context=context)

    assert input_config[field] == value


def test_msd_parent_network_keeps_valid_child_options():
    model = NetworkParentConfigModel.from_config(
        {
            "network_name": "N",
            "network_mode": "layer3",
            "vrf_name": "BLUE",
            "child_fabric_config": [
                {
                    "fabric_name": "site1",
                    "x_connect": False,
                    "multicast_group_address": "239.1.1.53",
                    "dhcp_servers": [{"server_address": "192.0.2.10"}],
                    "loopback_id": 101,
                    "trm_enable": True,
                    "igmp_version": 3,
                    "ipv6_trm": True,
                    "netflow_enable": True,
                    "vlan_netflow_monitor": "VLAN_MON",
                    "interface_netflow_monitor": "INT_MON",
                    "gateway_on_border": True,
                }
            ],
        },
        context={"fabric_type": "multisite_parent"},
    )

    config = model.to_config(exclude_unset=True)
    assert set(config) == {"network_name", "network_mode", "vrf_name", "child_fabric_config"}
    child = config["child_fabric_config"][0]
    assert child["fabric_name"] == "site1"
    assert child["multicast_group_address"] == "239.1.1.53"
    assert child["dhcp_servers"] == [{"server_address": "192.0.2.10"}]
    assert child["trm_enable"] is True
    assert child["netflow_enable"] is True
    assert child["gateway_on_border"] is True


def test_parent_network_reports_all_misplaced_fields():
    input_config = {
        "network_name": "N",
        "network_mode": "layer3",
        "vrf_name": "BLUE",
        "x_connect": False,
        "multicast_group_address": "239.1.1.53",
        "dhcp_servers": [{"server_address": "192.0.2.10"}],
        "loopback_id": 101,
        "trm_enable": True,
        "igmp_version": 3,
        "ipv6_trm": True,
        "netflow_enable": True,
        "vlan_netflow_monitor": "VLAN_MON",
        "interface_netflow_monitor": "INT_MON",
        "gateway_on_border": True,
    }
    with pytest.raises(ValidationError, match="must be set under child_fabric_config") as error:
        NetworkParentConfigModel.from_config(input_config, context={"state": "merged"})

    message = error.value.errors()[0]["msg"]
    assert all(field in message for field in PARENT_CHILD_ONLY_NETWORK_FIELDS)


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_parent_network_does_not_reject_omitted_child_option_defaults(state):
    config = {"network_name": "N", "network_mode": "layer2", **dict.fromkeys(PARENT_CHILD_ONLY_NETWORK_FIELDS)}
    model = NetworkParentConfigModel.from_config(config, context={"state": state})
    assert model.netflow_enable is False
    assert model.to_config(exclude_unset=True) == {"network_name": "N", "network_mode": "layer2"}


@pytest.mark.parametrize("field,value", [("dhcp_servers", []), ("vlan_netflow_monitor", "")])
def test_parent_network_rejects_explicit_empty_child_options(field, value):
    with pytest.raises(ValidationError, match="must be set under child_fabric_config"):
        NetworkParentConfigModel.from_config({"network_name": "N", field: value}, context={"state": "merged"})


@pytest.mark.parametrize(
    "parent_feature,child_field,value",
    [
        ("trm_enable", "igmp_version", 3),
        ("netflow_enable", "vlan_netflow_monitor", "VLAN_MON"),
        ("netflow_enable", "interface_netflow_monitor", "INTF_MON"),
    ],
)
def test_network_child_dependencies_require_enabled_parent_or_child(parent_feature, child_field, value):
    config = {
        "network_name": "N",
        "network_mode": "layer3",
        "vrf_name": "BLUE",
        "child_fabric_config": [{"fabric_name": "site1", child_field: value}],
    }
    with pytest.raises(ValidationError, match=f"{child_field} requires {parent_feature}=true"):
        NetworkParentConfigModel.from_config(config)

    config["child_fabric_config"][0][parent_feature] = True
    assert getattr(NetworkParentConfigModel.from_config(config).child_fabric_config[0], parent_feature) is True

    config["child_fabric_config"][0][parent_feature] = False
    with pytest.raises(ValidationError, match=f"{parent_feature}=true"):
        NetworkParentConfigModel.from_config(config)


@pytest.mark.parametrize(
    "prerequisite,dependent,value",
    [
        ("trm_enable", "igmp_version", 3),
        ("netflow_enable", "vlan_netflow_monitor", "VLAN_MON"),
        ("netflow_enable", "interface_netflow_monitor", "INTF_MON"),
    ],
)
def test_network_parent_merged_child_dependencies_defer_omitted_prerequisites(prerequisite, dependent, value):
    config = {"network_name": "N", "child_fabric_config": [{"fabric_name": "site1", dependent: value}]}
    model = NetworkParentConfigModel.from_config(config, context={"state": "merged", "defer_omitted_network_mode": True})
    assert model.to_config(exclude_unset=True)["child_fabric_config"][0] == config["child_fabric_config"][0]
    for state in ("replaced", "overridden"):
        with pytest.raises(ValidationError, match=f"{dependent} requires {prerequisite}=true"):
            NetworkParentConfigModel.from_config(config, context={"state": state, "defer_omitted_network_mode": True})

    config["child_fabric_config"][0][prerequisite] = False
    with pytest.raises(ValidationError, match=f"{dependent} requires {prerequisite}=true|netflow monitor fields require {prerequisite}=true"):
        NetworkParentConfigModel.from_config(config, context={"state": "merged", "defer_omitted_network_mode": True})


@pytest.mark.parametrize(
    "prerequisite,dependent,value",
    [
        ("trm_enable", "igmp_version", 3),
        ("netflow_enable", "vlan_netflow_monitor", "VLAN_MON"),
        ("netflow_enable", "interface_netflow_monitor", "INTF_MON"),
    ],
)
def test_standalone_merged_dependencies_defer_only_omitted_prerequisites(prerequisite, dependent, value):
    config = {"network_name": "N", "network_mode": "layer3", "vrf_name": "BLUE", dependent: value}
    model = NetworkConfigModel.from_config(config, context={"state": "merged"})
    assert getattr(model, dependent) == value
    assert prerequisite not in model.to_config(exclude_unset=True)
    for state in ("replaced", "overridden", "staged"):
        with pytest.raises(ValidationError, match=f"{prerequisite}=true"):
            NetworkConfigModel.from_config(config, context={"state": state})

    config[prerequisite] = False
    with pytest.raises(ValidationError, match=f"{prerequisite}=true"):
        NetworkConfigModel.from_config(config, context={"state": "merged"})
    config[prerequisite] = True
    assert getattr(NetworkConfigModel.from_config(config, context={"state": "merged"}), prerequisite) is True


@pytest.mark.parametrize("state", ["gathered", "deleted"])
def test_network_read_only_and_deleted_skip_child_feature_prerequisites(state):
    config = {"network_name": "N", "child_fabric_config": [{"fabric_name": "site1", "igmp_version": 3}]}
    model = NetworkParentConfigModel.from_config(config, context={"state": state})
    assert model.child_fabric_config[0].trm_enable is None


@pytest.mark.parametrize(
    "value,expected",
    [
        (None, False),
        ({"arpSuppression": False, "fabricData": "unexpected"}, False),
        ({"arpSuppression": False, "fabricData": None}, True),
        ({"arpSuppression": False, "fabricData": {"netflow": True}}, False),
        ({"arpSuppression": False, "fabricData": {"netflow": False}}, True),
    ],
)
def test_layer2_controller_default_detection_handles_nonstandard_fabric_data(value, expected):
    assert VxlanNetworkModel._is_layer2_default_l3_data(value) == expected


def test_network_gathered_flatteners_ignore_empty_and_unstructured_data():
    flattened = {}
    NetworkBaseModel._flatten_l3_data(flattened, {})
    NetworkBaseModel._flatten_l2_data(flattened, None)
    assert flattened == {}
    assert NetworkBaseModel._nested_config(object()) == {}
    assert DefaultL3DataModel().to_layer2_payload(exclude_unset=True) == {}
    assert NetworkBaseModel._nested_config(DefaultL3DataModel(mtu=9000))["mtu"] == 9000


def test_custom_layer2_gathered_output_keeps_explicit_l3_data():
    model = CustomNetworkModel.from_response({"networkName": "CUSTOM", "networkType": "userDefined", "networkMode": "layer2", "l3Data": {"mtu": 9000}})
    assert model.to_gathered_config()["mtu"] == 9000


def test_generic_network_factory_and_routed_layer2_gathered_paths():
    generic = NetworkBaseModel.from_config({"network_name": "CUSTOM", "network_type": "unknown"})
    assert isinstance(generic, NetworkBaseModel)
    assert generic.network_type == "unknown"
    assert "vlan_network_type" not in NetworkBaseModel.from_config({"network_name": "N"}).to_config(exclude_unset=True)
    routed = RoutedNetworkModel.from_response({"networkName": "R", "networkType": "routed", "networkMode": "layer2"})
    assert routed.to_gathered_config()["network_mode"] == "layer2"
    assert routed.to_payload()["networkMode"] == "layer2"


@pytest.mark.parametrize(
    "model_cls,l2_cls,l3_cls",
    [
        (VxlanNetworkModel, DefaultL2DataModel, DefaultL3DataModel),
        (VxlanIbgpNetworkModel, DefaultL2DataModel, DefaultL3DataModel),
        (VxlanEbgpNetworkModel, DefaultL2DataModel, DefaultL3DataModel),
        (VxlanCampusNetworkModel, DefaultL2DataModel, DefaultL3DataModel),
        (AimlVxlanIbgpNetworkModel, DefaultL2DataModel, DefaultL3DataModel),
        (AimlVxlanEbgpNetworkModel, DefaultL2DataModel, DefaultL3DataModel),
        (RoutedNetworkModel, ClassicOrRoutedL2DataModel, ClassicOrRoutedL3DataModel),
        (AimlRoutedNetworkModel, ClassicOrRoutedL2DataModel, ClassicOrRoutedL3DataModel),
        (ClassicLanEnhancedNetworkModel, ClassicOrRoutedL2DataModel, ClassicOrRoutedL3DataModel),
    ],
)
def test_network_factories_select_matching_typed_models(model_cls, l2_cls, l3_cls):
    """Verify configuration and controller rows select the same concrete nested schemas."""
    network_type = model_cls.model_fields["network_type"].default.value
    proposed = NetworkBaseModel.from_config({"network_name": "USERS", "network_type": network_type, "l2_data": {}, "l3_data": {}}, context={"state": "merged"})
    existing = NetworkBaseModel.from_response({"networkName": "USERS", "networkType": network_type, "l2Data": {}, "l3Data": {}})
    for model in (proposed, existing):
        assert isinstance(model, model_cls)
        assert isinstance(model.l2_data, l2_cls)
        assert isinstance(model.l3_data, l3_cls)
        assert not model.l2_data.model_fields_set
        assert not model.l3_data.model_fields_set
    assert existing.get_diff(proposed, exclude_unset=True)


@pytest.mark.parametrize("network_type", ["routed", "classicLanEnhanced", "aimlRouted"])
@pytest.mark.parametrize("group_field", ["hsrpVrrpGroupNumber", "hsrpVrrpGroupNumberV6"])
@pytest.mark.parametrize("group_number", [0, 100, 4095])
def test_routed_network_group_number_collection_readback_preserves_integer(network_type, group_field, group_number):
    row = {"networkName": "USERS", "networkType": network_type, "networkMode": "layer3", "l3Data": {group_field: group_number}}

    collection = NDConfigCollection.from_api_response([row], NetworkBaseModel)

    network = collection.get("USERS")
    assert isinstance(network.l3_data, ClassicOrRoutedL3DataModel)
    assert network.to_payload(exclude_unset=True)["l3Data"][group_field] == group_number
    assert network.to_diff_dict(exclude_unset=True)["l3Data"][group_field] == group_number
    assert network.to_gathered_config()["network_name"] == "USERS"


@pytest.mark.parametrize("network_type", ["routed", "classicLanEnhanced", "aimlRouted"])
@pytest.mark.parametrize("group_field", ["hsrpVrrpGroupNumber", "hsrpVrrpGroupNumberV6"])
@pytest.mark.parametrize("invalid", [-1, 4096, {"group": 100}])
def test_routed_network_group_number_readback_rejects_invalid_values(network_type, group_field, invalid):
    row = {"networkName": "USERS", "networkType": network_type, "networkMode": "layer3", "l3Data": {group_field: invalid}}

    with pytest.raises(ValidationError):
        NDConfigCollection.from_api_response([row], NetworkBaseModel)


@pytest.mark.parametrize("network_type", ["routed", "classicLanEnhanced", "aimlRouted"])
@pytest.mark.parametrize(
    "field,address",
    [
        ("activePrimaryInterfaceIpv4", "192.0.2.1"),
        ("standbyBackupInterfaceIpv4", "192.0.2.2"),
        ("activePrimaryInterfaceIpv6", "2001:db8::1"),
        ("standbyBackupInterfaceIpv6", "2001:db8::2"),
        ("virtualPrimaryLinkLocalIpv6", "fe80::1"),
        ("activePrimaryInterfaceIpv4", "192.0.2.1/24"),
        ("standbyBackupInterfaceIpv4", "192.0.2.2/24"),
        ("activePrimaryInterfaceIpv6", "2001:db8::1/64"),
        ("standbyBackupInterfaceIpv6", "2001:db8::2/64"),
    ],
)
def test_routed_network_interface_address_collection_readback_preserves_host_and_cidr(network_type, field, address):
    row = {"networkName": "USERS", "networkType": network_type, "networkMode": "layer3", "l3Data": {field: address}}

    network = NDConfigCollection.from_api_response([row], NetworkBaseModel).get("USERS")

    assert isinstance(network.l3_data, ClassicOrRoutedL3DataModel)
    assert network.to_payload(exclude_unset=True)["l3Data"][field] == address
    assert network.to_diff_dict(exclude_unset=True)["l3Data"][field] == address
    assert network.to_gathered_config()["network_name"] == "USERS"
    assert network.get_diff(NetworkBaseModel.from_response(row), exclude_unset=True)


@pytest.mark.parametrize("network_type", ["routed", "classicLanEnhanced", "aimlRouted"])
@pytest.mark.parametrize(
    "field,address",
    [
        ("activePrimaryInterfaceIpv4", "192.0.2.999"),
        ("standbyBackupInterfaceIpv4", "2001:db8::1"),
        ("activePrimaryInterfaceIpv6", "192.0.2.1"),
        ("standbyBackupInterfaceIpv6", "2001:db8::zz"),
        ("virtualPrimaryLinkLocalIpv6", "192.0.2.1"),
        ("virtualPrimaryLinkLocalIpv6", "fe80::1/64"),
        ("gatewayIpv4Address", "192.0.2.1"),
        ("gatewayIpv6Address", "2001:db8::1"),
    ],
)
def test_routed_network_interface_readback_rejects_invalid_and_unmasked_gateways(network_type, field, address):
    row = {"networkName": "USERS", "networkType": network_type, "networkMode": "layer3", "l3Data": {field: address}}

    with pytest.raises(ValidationError):
        NDConfigCollection.from_api_response([row], NetworkBaseModel)


def test_vxlan_nested_models_apply_defaults_without_manufacturing_explicit_fields():
    """Verify natural nested conversion preserves model defaults separately from supplied values."""
    model = VxlanIbgpNetworkModel(networkName="USERS", l2Data={"fabricData": {}}, l3Data={"fabricData": {}})
    assert isinstance(model.l2_data.fabric_data, DefaultL2FabricDataModel)
    assert isinstance(model.l3_data.fabric_data, VxlanL3FabricDataModel)
    assert model.l3_data.mtu == 9216
    assert model.l3_data.arp_suppression is False
    assert model.l3_data.fabric_data.netflow is False
    assert model.to_payload(exclude_unset=True) == {"networkName": "USERS", "l2Data": {"fabricData": {}}, "l3Data": {"fabricData": {}}}


@pytest.mark.parametrize(
    "network_type",
    ["vxlan", "vxlanIbgp", "vxlanEbgp", "vxlanCampus", "aimlVxlanIbgp", "aimlVxlanEbgp"],
)
@pytest.mark.parametrize("network_mode", ["layer3", "layer2WithVrf"])
def test_vxlan_response_does_not_invent_missing_mtu(network_type, network_mode):
    """Controller readback must not turn an omitted MTU into the write default."""
    response = {
        "networkName": "USERS",
        "networkType": network_type,
        "networkMode": network_mode,
        "vrfName": "TENANT",
        "l3Data": {"arpSuppression": False},
    }
    existing = NetworkBaseModel.from_response(response)
    assert existing.l3_data.mtu is None
    assert "mtu" not in existing.l3_data.model_fields_set
    assert "mtu" not in existing.to_gathered_config()
    assert "mtu" not in existing.to_diff_dict()["l3Data"]
    assert "mtu" not in existing.to_payload()["l3Data"]

    desired_default = NetworkBaseModel.from_config({**response, "l3Data": {"arpSuppression": False}})
    assert desired_default.l3_data.mtu == 9216
    assert desired_default.to_payload()["l3Data"]["mtu"] == 9216
    assert existing.get_diff(desired_default, exclude_unset=True)

    desired_explicit = NetworkBaseModel.from_config({**response, "l3Data": {"mtu": 4000}})
    assert not existing.get_diff(desired_explicit, exclude_unset=True)

    observed_explicit = NetworkBaseModel.from_response({**response, "l3Data": {"mtu": 4000}})
    assert observed_explicit.l3_data.mtu == 4000
    assert observed_explicit.to_gathered_config()["mtu"] == 4000
    assert observed_explicit.get_diff(desired_explicit, exclude_unset=True)


def test_vxlan_factory_nested_merge_preserves_omissions_and_explicit_clears():
    """Verify typed nested merging retains omitted data and sends explicit false and empty lists."""
    existing = NetworkBaseModel.from_response(
        {
            "networkName": "USERS",
            "networkType": "vxlanIbgp",
            "l3Data": {"mtu": 9000, "arpSuppression": True, "fabricData": {"netflow": True, "dhcpServers": [{"serverAddress": "192.0.2.10"}]}},
        }
    )
    proposed = NetworkBaseModel.from_config(
        {"network_name": "USERS", "network_type": "vxlanIbgp", "l3_data": {"arp_suppression": False, "fabric_data": {"dhcp_servers": []}}}
    )
    payload = existing.merge(proposed).to_payload()
    assert payload["l3Data"]["mtu"] == 9000
    assert payload["l3Data"]["arpSuppression"] is False
    assert payload["l3Data"]["fabricData"]["netflow"] is True
    assert payload["l3Data"]["fabricData"]["dhcpServers"] == []


@pytest.mark.parametrize("factory", [NetworkBaseModel.from_config, NetworkBaseModel.from_response])
def test_known_network_schema_cannot_fall_back_to_unvalidated_nested_dictionary(factory):
    """Verify invalid known-type nested configuration is rejected instead of accepted as a raw dictionary."""
    with pytest.raises(ValidationError):
        factory({"networkType": "vxlanIbgp", "l3Data": {"mtu": 99999}})


def test_custom_network_factories_preserve_raw_nested_configuration():
    """Verify custom template data remains untyped and is not populated with VXLAN defaults."""
    data = {"networkName": "CUSTOM", "networkType": "userDefined", "l2Data": {}, "l3Data": {"customSetting": {"enabled": False}}}
    for factory in (NetworkBaseModel.from_config, NetworkBaseModel.from_response):
        model = factory(data)
        assert isinstance(model, CustomNetworkModel)
        assert model.to_payload()["l2Data"] == {}
        assert model.to_payload()["l3Data"] == data["l3Data"]


@pytest.mark.parametrize("network_mode", ["layer3", "layer2WithVrf"])
@pytest.mark.parametrize("collection", ["dhcp", "ipv4", "ipv6"])
@pytest.mark.parametrize("readback", ["missing", "null", "empty"])
@pytest.mark.parametrize("exclude_unset", [False, True])
def test_vxlan_empty_collection_matches_absent_null_or_empty_readback(network_mode, collection, readback, exclude_unset):
    """Verify cleared collection equivalence without changing public output or write payloads."""
    l3_data = {"mtu": 9216, "arpSuppression": False, "fabricData": {"netflow": False}}
    field = {"dhcp": "dhcpServers", "ipv4": "secondaryGatewayIpv4Collection", "ipv6": "secondaryGatewayIpv6Collection"}[collection]
    if readback != "missing":
        target = l3_data["fabricData"] if collection == "dhcp" else l3_data
        target[field] = None if readback == "null" else []
    existing = NetworkBaseModel.from_response({"networkName": "USERS", "networkType": "vxlanIbgp", "networkMode": network_mode, "l3Data": l3_data})
    desired_l3 = {"fabricData": {field: []}} if collection == "dhcp" else {field: [], "fabricData": {}}
    proposed = NetworkBaseModel.from_config({"networkName": "USERS", "networkType": "vxlanIbgp", "network_mode": network_mode, "l3Data": desired_l3})
    payload_before = existing.to_payload()
    config_before = existing.to_config()
    assert existing.get_diff(proposed, exclude_unset=exclude_unset)
    assert existing.to_payload() == payload_before
    assert existing.to_config() == config_before
    desired_payload = proposed.to_payload(exclude_unset=True)["l3Data"]
    assert (desired_payload["fabricData"] if collection == "dhcp" else desired_payload)[field] == []


@pytest.mark.parametrize("collection", ["dhcp", "ipv4", "ipv6"])
@pytest.mark.parametrize("exclude_unset", [False, True])
def test_vxlan_nonempty_collection_still_requires_explicit_clear(collection, exclude_unset):
    """Verify equivalence never hides a real nonempty-to-empty change."""
    field, values = {
        "dhcp": ("dhcpServers", [{"serverAddress": "192.0.2.10"}]),
        "ipv4": ("secondaryGatewayIpv4Collection", ["192.0.2.1/24"]),
        "ipv6": ("secondaryGatewayIpv6Collection", ["2001:db8::1/64"]),
    }[collection]
    current_l3 = {"fabricData": {field: values}} if collection == "dhcp" else {field: values}
    desired_l3 = {"fabricData": {field: []}} if collection == "dhcp" else {field: []}
    existing = NetworkBaseModel.from_response({"networkName": "USERS", "networkType": "vxlanIbgp", "l3Data": current_l3})
    proposed = NetworkBaseModel.from_config({"networkName": "USERS", "networkType": "vxlanIbgp", "l3Data": desired_l3})
    assert not existing.get_diff(proposed, exclude_unset=exclude_unset)
    merged_l3 = existing.merge(proposed).to_payload()["l3Data"]
    assert (merged_l3["fabricData"] if collection == "dhcp" else merged_l3)[field] == []


@pytest.mark.parametrize("collection", ["dhcp", "ipv4", "ipv6"])
@pytest.mark.parametrize("explicit_null", [False, True])
def test_vxlan_omitted_or_null_merged_collection_preserves_existing_entries(collection, explicit_null):
    """Verify comparison normalization does not introduce clearing intent for sparse omitted or None input."""
    field, alias, values = {
        "dhcp": ("dhcp_servers", "dhcpServers", [{"serverAddress": "192.0.2.10"}]),
        "ipv4": ("secondary_gateway_ipv4_collection", "secondaryGatewayIpv4Collection", ["192.0.2.1/24"]),
        "ipv6": ("secondary_gateway_ipv6_collection", "secondaryGatewayIpv6Collection", ["2001:db8::1/64"]),
    }[collection]
    current_l3 = {"fabricData": {alias: values}} if collection == "dhcp" else {alias: values}
    input_value = {field: None} if explicit_null else {}
    desired_l3 = {"fabric_data": input_value} if collection == "dhcp" else input_value
    existing = NetworkBaseModel.from_response({"networkName": "USERS", "networkType": "vxlanIbgp", "l3Data": current_l3})
    proposed = NetworkBaseModel.from_config({"network_name": "USERS", "network_type": "vxlanIbgp", "l3_data": desired_l3})
    proposed_l3 = proposed.to_diff_dict(exclude_unset=True)["l3Data"]
    assert alias not in (proposed_l3["fabricData"] if collection == "dhcp" else proposed_l3)
    assert existing.get_diff(proposed, exclude_unset=True)
    merged_l3 = existing.merge(proposed).to_payload()["l3Data"]
    assert (merged_l3["fabricData"] if collection == "dhcp" else merged_l3)[alias] == values


def test_vxlan_collection_equivalence_handles_absent_nested_blocks_only_in_comparison():
    """Verify a missing L3 or fabric block represents no entries without manufacturing payload fields."""
    existing = NetworkBaseModel.from_response({"networkName": "USERS", "networkType": "vxlanIbgp"})
    proposed = NetworkBaseModel.from_config({"networkName": "USERS", "networkType": "vxlanIbgp", "l3Data": {"fabricData": {"dhcpServers": []}}})
    assert existing.get_diff(proposed, exclude_unset=True)
    assert "l3Data" not in existing.to_payload()


@pytest.mark.parametrize("network_mode", ["layer3", "layer2WithVrf"])
@pytest.mark.parametrize("exclude_unset", [False, True])
@pytest.mark.parametrize("role", ["normal", "privatePrimary"])
@pytest.mark.parametrize("fabric_data", ["missing", None, {}, {"netflow": False}, {"netflow": True, "ipv4Trm": True, "igmpVersion": 3}])
def test_parent_l3_comparison_excludes_child_owned_values_without_changing_readback(network_mode, exclude_unset, role, fabric_data):
    current_l3 = {"gatewayIpv4Address": "192.0.2.1/24", "mtu": 9216, "arpSuppression": False}
    if fabric_data != "missing":
        current_l3["fabricData"] = fabric_data
    current = NetworkBaseModel.from_response(
        {"networkName": "N", "networkType": "vxlan", "networkMode": network_mode, "vlanNetworkType": role, "vrfName": "BLUE", "l3Data": current_l3}
    )
    proposed = NetworkBaseModel.from_config(
        {
            "networkName": "N",
            "networkType": "vxlan",
            "networkMode": network_mode,
            "vlanNetworkType": role,
            "vrfName": "BLUE",
            "l3Data": {"gatewayIpv4Address": "192.0.2.1/24", "fabricData": {}},
        }
    )
    before = current.to_payload()
    gathered = current.to_gathered_config()
    intent = proposed.to_payload(exclude_unset=True)
    assert current.get_diff(proposed, exclude_unset=exclude_unset)
    assert "fabricData" not in current.to_diff_dict()["l3Data"]
    assert "fabricData" not in proposed.to_diff_dict(exclude_unset=exclude_unset)["l3Data"]
    assert current.to_payload() == before
    assert current.to_gathered_config() == gathered
    assert proposed.to_payload(exclude_unset=True) == intent


@pytest.mark.parametrize("network_mode", ["layer3", "layer2WithVrf"])
@pytest.mark.parametrize("exclude_unset", [False, True])
@pytest.mark.parametrize(
    "field,old,new",
    [
        ("gatewayIpv4Address", "192.0.2.1/24", "192.0.2.9/24"),
        ("gatewayIpv6Address", "2001:db8::1/64", "2001:db8::9/64"),
        ("mtu", 9000, 9216),
        ("arpSuppression", True, False),
        ("routingTag", 12345, 0),
        ("vlanInterfaceDescription", "OLD", ""),
        ("secondaryGatewayIpv4Collection", ["192.0.2.2/24"], []),
        ("secondaryGatewayIpv6Collection", ["2001:db8::2/64"], []),
    ],
)
def test_parent_l3_comparison_retains_owned_updates_and_explicit_clears(network_mode, exclude_unset, field, old, new):
    common = {"networkName": "N", "networkType": "vxlan", "networkMode": network_mode, "vrfName": "BLUE"}
    defaults = {"mtu": 9216, "arpSuppression": False}
    current = NetworkBaseModel.from_response({**common, "l3Data": {**defaults, field: old, "fabricData": {"netflow": True}}})
    proposed = NetworkBaseModel.from_config({**common, "l3Data": {**defaults, field: new, "fabricData": {}}})
    before = current.to_payload()
    intent = proposed.to_payload(exclude_unset=True)
    assert current.get_diff(proposed, exclude_unset=exclude_unset) is False
    assert proposed.to_diff_dict(exclude_unset=exclude_unset)["l3Data"][field] == new
    assert current.to_payload() == before
    assert proposed.to_payload(exclude_unset=True) == intent


@pytest.mark.parametrize("network_type", ["vxlanIbgp", "vxlanEbgp", "vxlanCampus", "aimlVxlanIbgp", "aimlVxlanEbgp", "userDefined"])
@pytest.mark.parametrize("exclude_unset", [False, True])
@pytest.mark.parametrize(
    "field,current_value,desired_value", [("netflow", True, False), ("ipv4Trm", False, True), ("dhcpServers", [{"serverAddress": "192.0.2.10"}], [])]
)
def test_nonparent_l3_comparison_still_manages_fabric_data(network_type, exclude_unset, field, current_value, desired_value):
    common = {"networkName": "N", "networkType": network_type, "networkMode": "layer3"}
    current = NetworkBaseModel.from_response({**common, "l3Data": {"fabricData": {field: current_value}}})
    proposed = NetworkBaseModel.from_config({**common, "l3Data": {"fabricData": {field: desired_value}}})
    assert current.get_diff(proposed, exclude_unset=exclude_unset) is False
    assert proposed.to_diff_dict(exclude_unset=exclude_unset)["l3Data"]["fabricData"][field] == desired_value


@pytest.mark.parametrize("existing_l2", [None, {}, {"xConnect": False}, {"vlanName": ""}, {"fabricData": {}}])
@pytest.mark.parametrize("proposed_l2", [None, {}, {"xConnect": False}, {"vlanName": ""}, {"fabricData": {}}])
@pytest.mark.parametrize("exclude_unset", [False, True])
def test_mcfg_parent_default_l2_blocks_compare_equally_without_mutating_models(existing_l2, proposed_l2, exclude_unset):
    current = {"networkName": "N", "networkType": "vxlan", "networkMode": "layer3"}
    desired = dict(current)
    if existing_l2 is not None:
        current["l2Data"] = existing_l2
    if proposed_l2 is not None:
        desired["l2Data"] = proposed_l2
    existing = NetworkBaseModel.from_response(current)
    proposed = NetworkBaseModel.from_config(desired)
    before = existing.to_payload()
    intent = proposed.to_payload(exclude_unset=True)
    assert existing.get_diff(proposed, exclude_unset=exclude_unset)
    assert proposed.get_diff(existing)
    assert existing.to_payload() == before
    assert proposed.to_payload(exclude_unset=True) == intent


@pytest.mark.parametrize("exclude_unset", [False, True])
@pytest.mark.parametrize(
    "current_l2,desired_l2",
    [
        ({"vlanName": "OLD"}, {"vlanName": "NEW"}),
        ({"vlanName": "OLD"}, {"vlanName": ""}),
        ({"xConnect": True}, {"xConnect": False}),
        ({"xConnect": False}, {"xConnect": True}),
        ({"fabricData": {"multicastGroup": "239.1.1.1"}}, {"fabricData": {"multicastGroup": "239.1.1.2"}}),
    ],
)
def test_mcfg_parent_comparison_retains_actionable_l2_values_and_clears(current_l2, desired_l2, exclude_unset):
    existing = NetworkBaseModel.from_response({"networkName": "N", "networkType": "vxlan", "l2Data": current_l2})
    proposed = NetworkBaseModel.from_config({"networkName": "N", "networkType": "vxlan", "l2Data": desired_l2})
    assert not existing.get_diff(proposed, exclude_unset=exclude_unset)


@pytest.mark.parametrize("l2_data", [{"vlanName": "OLD"}, {"xConnect": True}])
def test_mcfg_parent_full_comparison_still_detects_omitted_nondefault_l2_values(l2_data):
    existing = NetworkBaseModel.from_response({"networkName": "N", "networkType": "vxlan", "l2Data": l2_data})
    proposed = NetworkBaseModel.from_config({"networkName": "N", "networkType": "vxlan"})
    assert not existing.get_diff(proposed)
    assert existing.get_diff(proposed, exclude_unset=True)


@pytest.mark.parametrize("network_type", ["vxlan", "vxlanIbgp", "vxlanEbgp", "vxlanCampus", "aimlVxlanIbgp", "aimlVxlanEbgp"])
@pytest.mark.parametrize("exclude_unset", [False, True])
@pytest.mark.parametrize("desired_group", [None, "239.1.1.77", "239.1.1.78"])
def test_vxlan_multicast_omission_preserves_controller_value_but_explicit_changes_remain_actionable(network_type, exclude_unset, desired_group):
    existing = NetworkBaseModel.from_response(
        {"networkName": "N", "networkType": network_type, "l2Data": {"xConnect": False, "fabricData": {"multicastGroup": "239.1.1.77"}}}
    )
    desired_l2 = {"xConnect": False}
    if desired_group is not None:
        desired_l2["fabricData"] = {"multicastGroup": desired_group}
    proposed = NetworkBaseModel.from_config({"networkName": "N", "networkType": network_type, "l2Data": desired_l2})
    before = existing.to_payload()
    requested = proposed.to_payload(exclude_unset=True)
    assert existing.get_diff(proposed, exclude_unset=exclude_unset) is (desired_group != "239.1.1.78")
    assert existing.to_payload() == before
    assert proposed.to_payload(exclude_unset=True) == requested
    assert existing.to_gathered_config()["multicast_group_address"] == "239.1.1.77"
    assert requested["l2Data"].get("fabricData", {}).get("multicastGroup") == desired_group


@pytest.mark.parametrize("exclude_unset", [False, True])
def test_custom_network_multicast_omission_retains_raw_dictionary_comparison(exclude_unset):
    existing = NetworkBaseModel.from_response({"networkName": "N", "networkType": "userDefined", "l2Data": {"fabricData": {"multicastGroup": "239.1.1.77"}}})
    proposed = NetworkBaseModel.from_config({"networkName": "N", "networkType": "userDefined", "l2Data": {}})
    assert existing.get_diff(proposed, exclude_unset=exclude_unset) is exclude_unset


@pytest.mark.parametrize("network_type", ["vxlan", "vxlanIbgp", "vxlanEbgp", "vxlanCampus", "aimlVxlanIbgp", "aimlVxlanEbgp"])
@pytest.mark.parametrize("reset_field", [{"vlanName": "OLD_NAME"}, {"xConnect": True}])
def test_multicast_omission_policy_does_not_hide_other_l2_resets(network_type, reset_field):
    current_l2 = {"xConnect": False, "fabricData": {"multicastGroup": "239.1.1.77"}, **reset_field}
    existing = NetworkBaseModel.from_response({"networkName": "N", "networkType": network_type, "l2Data": current_l2})
    proposed = NetworkBaseModel.from_config({"networkName": "N", "networkType": network_type, "l2Data": {"xConnect": False}})
    assert not existing.get_diff(proposed)


@pytest.mark.parametrize("network_type", ["vxlanIbgp", "vxlanEbgp", "vxlanCampus", "aimlVxlanIbgp", "aimlVxlanEbgp", "userDefined"])
def test_mcfg_l2_comparison_defaults_do_not_apply_to_other_network_types(network_type):
    absent = NetworkBaseModel.from_config({"networkName": "N", "networkType": network_type})
    present = NetworkBaseModel.from_response({"networkName": "N", "networkType": network_type, "l2Data": {"xConnect": False}})
    if network_type == "userDefined":
        assert "l2Data" not in absent.to_diff_dict()
        assert present.to_diff_dict()["l2Data"] == {"xConnect": False}
    else:
        assert absent.to_diff_dict()["l2Data"] == {"vlanName": ""}
        assert present.to_diff_dict()["l2Data"] == {"vlanName": "", "xConnect": False}


def test_custom_network_comparison_does_not_apply_vxlan_collection_equivalence():
    """Verify raw custom schemas retain their own absent-versus-empty semantics."""
    existing = NetworkBaseModel.from_response({"networkName": "CUSTOM", "networkType": "userDefined", "l3Data": {}})
    proposed = NetworkBaseModel.from_config({"networkName": "CUSTOM", "networkType": "userDefined", "l3Data": {"dhcpServers": []}})
    assert not existing.get_diff(proposed, exclude_unset=True)


@pytest.mark.parametrize("trm", [{}, {"ipv4Trm": None}, {"ipv4Trm": False}, {"ipv4Trm": True}])
@pytest.mark.parametrize("igmp", [2, 3])
def test_primary_pvlan_igmp_removal_compares_only_with_ipv4_trm_enabled(trm, igmp):
    common = {"networkName": "PRIMARY", "networkType": "vxlanIbgp", "networkMode": "layer3", "vlanNetworkType": "privatePrimary"}
    l3 = {"mtu": 9216, "fabricData": trm}
    existing = NetworkBaseModel.from_response({**common, "l3Data": {**l3, "fabricData": {**trm, "igmpVersion": igmp}}})
    desired = NetworkBaseModel.from_config({**common, "l3Data": l3})

    assert existing.get_diff(desired) is (trm.get("ipv4Trm") is not True)
    assert existing.to_payload()["l3Data"]["fabricData"]["igmpVersion"] == igmp
    assert existing.to_gathered_config()["igmp_version"] == igmp
    if trm.get("ipv4Trm") is True:
        same = NetworkBaseModel.from_config({**common, "l3Data": {**l3, "fabricData": {**trm, "igmpVersion": igmp}}})
        changed = NetworkBaseModel.from_config({**common, "l3Data": {**l3, "fabricData": {**trm, "igmpVersion": 3 if igmp == 2 else 2}}})
        assert existing.get_diff(same)
        assert not existing.get_diff(changed)


@pytest.mark.parametrize("network_type", ["vxlan", "vxlanIbgp", "vxlanEbgp", "vxlanCampus", "aimlVxlanIbgp", "aimlVxlanEbgp"])
@pytest.mark.parametrize("exclude_unset", [False, True])
def test_layer2_vxlan_comparison_excludes_l3_only_without_changing_diagnostics(network_type, exclude_unset):
    existing = NetworkBaseModel.from_response(
        {"networkName": "USERS", "networkType": network_type, "networkMode": "layer2", "l3Data": {"fabricData": {"igmpVersion": 3}}}
    )
    proposed = NetworkBaseModel.from_config({"networkName": "USERS", "networkType": network_type, "network_mode": "layer2"})
    assert "l3Data" in existing.to_payload()
    assert "l3_data" in existing.to_config()
    expected = None if exclude_unset else {"fabricData": {"netflow": False}}
    assert existing.to_diff_dict(exclude_unset=exclude_unset).get("l3Data") == expected
    assert proposed.to_diff_dict(exclude_unset=exclude_unset).get("l3Data") == expected
    assert existing.get_diff(proposed, exclude_unset=exclude_unset)


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("network_mode", ["layer3", "layer2WithVrf"])
def test_x_connect_rejects_routed_capable_modes(state, network_mode):
    """Reject cross-connect only when the effective definition is not plain Layer 2."""
    with pytest.raises(ValidationError, match="x_connect is only valid for layer2 networks"):
        NetworkConfigModel.from_config({"network_name": "USERS", "network_mode": network_mode, "vrf_name": "T", "x_connect": True}, context={"state": state})
    with pytest.raises(ValidationError, match="x_connect is only valid for layer2 networks"):
        NetworkConfigModel.from_config(
            {"network_name": "USERS", "x_connect": True}, context={"state": state, "existing_network_mode": network_mode, "existing_vrf_name": "T"}
        )
    valid = NetworkConfigModel.from_config(
        {
            "network_name": "USERS",
            "network_mode": network_mode,
            "vrf_name": "T",
            "x_connect": False,
        },
        context={"state": state},
    )
    assert valid.x_connect is False


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged", "deleted", "gathered"])
def test_layer2_x_connect_and_read_only_selectors_remain_valid(state):
    """Keep valid Layer-2 writes and read/delete selectors independent of creation restrictions."""
    network_mode = "layer3" if state in ("deleted", "gathered") else "layer2"
    model = NetworkConfigModel.from_config({"network_name": "USERS", "network_mode": network_mode, "x_connect": True}, context={"state": state})
    assert model.x_connect is True


@pytest.mark.parametrize(
    "field,value,dependencies",
    [
        ("vrf_name", "T", {}),
        ("gateway_ipv6_address", "2001:db8::1/64", {}),
        ("secondary_gateway_ipv4_collection", [], {}),
        ("secondary_gateway_ipv6_collection", [], {}),
        ("vlan_intf_desc", "SVI", {}),
        ("routing_tag", 77, {}),
        ("dhcp_servers", [], {}),
        ("loopback_id", 1, {}),
        ("igmp_version", 2, {"trm_enable": True}),
        ("trm_enable", False, {}),
        ("ipv6_trm", False, {}),
        ("interface_netflow_monitor", "L3_MON", {"netflow_enable": True}),
        ("gateway_on_border", False, {}),
    ],
)
def test_layer2_rejects_remaining_l3_only_fields(field, value, dependencies):
    with pytest.raises(ValidationError, match="layer2 networks") as error:
        NetworkConfigModel.from_config({"network_name": "USERS", "network_mode": "layer2", field: value, **dependencies}, context={"state": "merged"})
    assert field in str(error.value)


@pytest.mark.parametrize("exclude_unset", [False, True])
def test_layer2_netflow_comparison_preserves_explicit_enable_and_disable(exclude_unset):
    """Keep genuine NetFlow changes actionable while suppressing unrelated L3 readback."""
    existing = NetworkBaseModel.from_response(
        {"networkName": "USERS", "networkType": "vxlanIbgp", "networkMode": "layer2", "l3Data": {"mtu": 9000, "fabricData": {"netflow": True}}}
    )
    disabled = NetworkBaseModel.from_config(
        {"networkName": "USERS", "networkType": "vxlanIbgp", "network_mode": "layer2", "l3Data": {"fabricData": {"netflow": False}}}
    )
    assert not existing.get_diff(disabled, exclude_unset=exclude_unset)
    assert existing.merge(disabled).l3_data.to_layer2_payload() == {"fabricData": {"netflow": False}}
    assert existing.merge(disabled).get_diff(disabled, exclude_unset=exclude_unset)
    absent = NetworkBaseModel.from_response({"networkName": "USERS", "networkType": "vxlanIbgp", "networkMode": "layer2"})
    assert absent.get_diff(disabled, exclude_unset=exclude_unset)


@pytest.mark.parametrize("network_mode", ["layer3", "layer2WithVrf"])
@pytest.mark.parametrize("exclude_unset", [False, True])
def test_routed_capable_vxlan_modes_retain_gathered_l3_and_detect_updates(network_mode, exclude_unset):
    existing = NetworkBaseModel.from_response(
        {
            "networkName": "USERS",
            "networkType": "vxlanIbgp",
            "networkMode": network_mode,
            "vrfName": "T",
            "l3Data": {"gatewayIpv4Address": "192.0.2.1/24", "mtu": 9000, "fabricData": {"ipv4Trm": True, "igmpVersion": 3}},
        }
    )
    gathered = existing.to_gathered_config()
    assert gathered["gateway_ipv4_address"] == "192.0.2.1/24"
    assert gathered["mtu"] == 9000
    assert gathered["igmp_version"] == 3
    NetworkConfigModel.from_config(gathered)
    proposed = NetworkBaseModel.from_config({"networkName": "USERS", "networkType": "vxlanIbgp", "network_mode": network_mode, "l3Data": {"mtu": 9100}})
    assert not existing.get_diff(proposed, exclude_unset=exclude_unset)
    assert existing.merge(proposed).to_payload()["l3Data"]["mtu"] == 9100


def test_layer2_custom_network_retains_its_own_l3_comparison_and_gathered_semantics():
    existing = CustomNetworkModel.from_response({"networkName": "CUSTOM", "networkMode": "layer2", "l3Data": {"mtu": 9000, "customSetting": True}})
    proposed = CustomNetworkModel.from_config({"network_name": "CUSTOM", "network_mode": "layer2", "l3_data": {"mtu": 9100}})
    assert existing.to_gathered_config()["mtu"] == 9000
    assert "l3Data" in existing.to_diff_dict()
    assert not existing.get_diff(proposed, exclude_unset=True)


def test_manage_network_validators_00010() -> None:
    """Verify network validators accept valid schema values."""
    assert NetworkValidators.validate_network_name("net1") == "net1"
    assert NetworkValidators.validate_vlan_id(2) == 2
    assert NetworkValidators.validate_network_id(16777214) == 16777214
    assert NetworkValidators.validate_cidrv4("192.0.2.1/24") == "192.0.2.1/24"
    assert NetworkValidators.validate_cidrv6("2001:db8::1/64") == "2001:db8::1/64"
    assert NetworkValidators.validate_multicast_ipv4("239.1.1.2") == "239.1.1.2"


def test_manage_network_validators_00020() -> None:
    """Verify network validators reject invalid schema values."""
    with pytest.raises(ValueError):
        NetworkValidators.validate_network_name("n" * 129)
    with pytest.raises(ValueError):
        NetworkValidators.validate_vlan_id(1)
    with pytest.raises(ValueError):
        NetworkValidators.validate_network_id(16777215)
    with pytest.raises(ValueError):
        NetworkValidators.validate_cidrv4("2001:db8::1/64")
    with pytest.raises(ValueError):
        NetworkValidators.validate_multicast_ipv4("192.0.2.1")


def test_manage_network_data_models_00100() -> None:
    """Verify VXLAN network aliasing and payload serialization."""
    model = VxlanNetworkModel(
        fabricName="fab1",
        networkName="net1",
        vrfName="vrf1",
        vlanId=3000,
        network_mode="layer3",
        l2Data=DefaultL2DataModel(vlanName="VLAN3000"),
        l3Data=DefaultL3DataModel(
            gatewayIpv4Address="192.0.2.1/24",
            gatewayIpv6Address="2001:db8::1/64",
            secondaryGatewayIpv4Collection=["192.0.2.2/24"],
            fabricData={
                "netflow": True,
                "l2NetflowMonitor": "L2_MON",
                "l3NetflowMonitor": "L3_MON",
            },
        ),
    )

    payload = model.to_payload()

    assert payload["networkType"] == "vxlan"
    assert payload["networkName"] == "net1"
    assert payload["networkMode"] == "layer3"
    assert "network_mode" not in payload
    assert payload["l2Data"]["vlanName"] == "VLAN3000"
    assert payload["l3Data"]["gatewayIpv4Address"] == "192.0.2.1/24"
    assert payload["l3Data"]["mtu"] == 9216
    assert payload["l3Data"]["fabricData"]["l2NetflowMonitor"] == "L2_MON"
    assert payload["l3Data"]["fabricData"]["l3NetflowMonitor"] == "L3_MON"


def test_manage_network_data_models_00105() -> None:
    """Verify API defaults and nested L2 fabricData properties."""
    model = DefaultL2DataModel(
        vlanName="VLAN3000",
        fabricData={
            "multicastGroup": "239.1.1.2",
            "dsVni": 50000,
        },
    )

    payload = model.to_payload()

    assert payload["fabricData"]["multicastGroup"] == "239.1.1.2"
    assert payload["fabricData"]["dsVni"] == 50000


def test_manage_network_data_models_00110() -> None:
    """Verify create/list/pre-info wrapper models."""
    network = VxlanNetworkModel(fabricName="fab1", networkName="net1", vrfName="vrf1")
    create = NetworkCreateRequestModel(networks=[network])
    listed = NetworkListResponseModel.model_validate({"networks": [network.to_payload()]}, by_alias=True)
    pre_info = NetworkPreInformationResponseModel.model_validate(
        {"multicastIp": "239.1.1.2", "l2Vni": 30000, "networkPrefix": "Network_", "vlanId": 3000},
        by_alias=True,
    )

    assert create.to_payload()["networks"][0]["networkName"] == "net1"
    assert listed.networks[0].network_name == "net1"
    assert pre_info.multicast_ip == "239.1.1.2"


def test_manage_network_data_models_00120() -> None:
    """Verify invalid network model values are rejected."""
    with pytest.raises(ValidationError):
        VxlanNetworkModel(fabricName="fab1", networkName="n" * 129, vrfName="vrf1")
    with pytest.raises(ValidationError):
        VxlanNetworkModel(fabricName="fab1", networkName="net1", vrfName="v" * 33)
    with pytest.raises(ValidationError):
        DefaultL3DataModel(gatewayIpv4Address="2001:db8::1/64")
    with pytest.raises(ValidationError):
        NetworkPreInformationResponseModel(multicastIp="192.0.2.1")


def test_manage_network_action_models_00200() -> None:
    """Verify network action request and response models."""
    switches = NetworkSwitchesListModel(networkNames=["net1"], switchIds=["FDO123"])
    remove = NetworkRemoveRequestModel(networkNames=["net1"])
    stretch = NetworkStretchPayloadModel.model_validate(
        {"attachments": [{"networkName": "net1", "stretch": "allBgwList"}]},
        by_alias=True,
    )
    multicast = MulticastIpResponseModel.model_validate({"multicastIp": "239.1.1.2"}, by_alias=True)

    assert switches.to_payload() == {"networkNames": ["net1"], "switchIds": ["FDO123"]}
    assert remove.to_payload() == {"networkNames": ["net1"]}
    assert stretch.attachments[0].network_name == "net1"
    assert multicast.multicast_ip == "239.1.1.2"


def test_manage_network_attachment_models_00300() -> None:
    """Verify network attachment payload and query response models."""
    access = AccessInterfaceModel(interfaceRange="Ethernet1/1")
    trunk = TrunkInterfaceModel(
        interfaceRange="Ethernet1/2",
        nativeVlan=True,
        mapping=SingleMappingModel(customerVlan=300),
    )
    attachment = NetworkAttachmentModel(
        networkName="net1",
        switchId="FDO123",
        vlanId=3000,
        attach=True,
        interfaces=[access, trunk],
    )
    payload = NetworkAttachDetachPayloadModel(attachments=[attachment]).to_payload()
    query = NetworkAttachmentQueryResponseModel.model_validate(
        {
            "attachments": [
                {
                    "networkName": "net1",
                    "switchId": "FDO123",
                    "vlanId": 3000,
                    "status": "pending",
                    "attach": True,
                    "networkId": 30000,
                }
            ]
        },
        by_alias=True,
    )

    assert payload["attachments"][0]["networkName"] == "net1"
    assert payload["attachments"][0]["interfaces"][0]["mode"] == "access"
    assert query.attachments[0].network_id == 30000
    assert isinstance(query.attachments[0], NetworkAttachmentDetailModel)


def test_manage_network_attachment_models_00310() -> None:
    """Verify invalid attachment values are rejected."""
    with pytest.raises(ValidationError):
        SingleMappingModel(customerVlan=1)
    with pytest.raises(ValidationError):
        NetworkAttachmentInterfaceModel(mode="trunk")
    with pytest.raises(ValidationError):
        NetworkAttachmentModel(networkName="net1", vlanId=1, attach=True)


def test_manage_network_attachment_config_models_00315() -> None:
    """Verify playbook interface config enforces trunk mapping bindings."""
    with pytest.raises(ValidationError, match="native_vlan cannot be true when mapping_type=single"):
        NetworkInterfaceConfigModel(
            mode="trunk",
            interface_range="Ethernet1/1",
            native_vlan=True,
            mapping_type="single",
            customer_vlan=300,
        )
    with pytest.raises(ValidationError, match="native_vlan can only be used when mode=trunk"):
        NetworkInterfaceConfigModel(
            mode="access",
            interface_range="Ethernet1/1",
            native_vlan=True,
        )
    with pytest.raises(ValidationError, match="mapping_type can only be used when mode=trunk"):
        NetworkInterfaceConfigModel(
            mode="access",
            interface_range="Ethernet1/1",
            mapping_type="single",
            customer_vlan=300,
        )
    with pytest.raises(ValidationError, match="customer_vlan can only be used when mapping_type=single"):
        NetworkInterfaceConfigModel(
            mode="trunk",
            interface_range="Ethernet1/1",
            customer_vlan=300,
        )
    with pytest.raises(ValidationError, match="customer_vlan can only be used when mapping_type=single"):
        NetworkInterfaceConfigModel(
            mode="trunk",
            interface_range="Ethernet1/1",
            mapping_type="none",
            customer_vlan=300,
        )
    with pytest.raises(ValidationError, match="mode must be one of"):
        NetworkInterfaceConfigModel(
            mode="host",
            interface_range="Ethernet1/1",
            interface_group_name="ifgrp1",
        )
    with pytest.raises(ValidationError, match="interface_group_name can only be used when mode is access or trunk"):
        NetworkInterfaceConfigModel(
            mode="pvlan_host",
            interface_range="Ethernet1/1",
            interface_group_name="ifgrp1",
        )

    native_only = NetworkInterfaceConfigModel(
        mode="trunk",
        interface_range="Ethernet1/1",
        native_vlan=True,
    )
    mapping_only = NetworkInterfaceConfigModel(
        mode="trunk",
        interface_range="Ethernet1/2",
        mapping_type="single",
        customer_vlan=300,
    )
    access_group = NetworkInterfaceConfigModel(
        mode="access",
        interface_range="Ethernet1/3",
        interface_group_name="ifgrp1",
    )

    assert native_only.native_vlan is True
    assert mapping_only.mapping_type == "single"
    assert mapping_only.customer_vlan == 300
    assert access_group.interface_group_name == "ifgrp1"


def test_manage_network_attachment_config_models_00316() -> None:
    """Verify vlan_network_type controls valid attachment interface modes."""
    with pytest.raises(ValidationError, match="mode=pvlan_host is not valid for vlan_network_type=normal"):
        NetworkConfigModel(
            network_name="net1",
            network_mode="layer2",
            attach=[{"ip_address": "192.0.2.10", "interfaces": [{"mode": "pvlan_host", "interface_range": "Ethernet1/1"}]}],
        )
    with pytest.raises(ValidationError, match="mode=pvlan_host is not valid for vlan_network_type=privatePrimary"):
        NetworkConfigModel(
            network_name="net1",
            network_mode="layer2",
            vlan_network_type="primary",
            attach=[{"ip_address": "192.0.2.10", "interfaces": [{"mode": "pvlan_host", "interface_range": "Ethernet1/1"}]}],
        )
    with pytest.raises(ValidationError, match="mode=trunk is not valid for vlan_network_type=privateSecondaryCommunity"):
        NetworkConfigModel(
            network_name="net1",
            network_mode="layer2",
            vlan_network_type="community",
            primary_network_id=30000,
            attach=[{"ip_address": "192.0.2.10", "interfaces": [{"mode": "trunk", "interface_range": "Ethernet1/1"}]}],
        )

    private_primary = NetworkConfigModel(
        network_name="net1",
        network_mode="layer2",
        vlan_network_type="primary",
        attach=[{"ip_address": "192.0.2.10", "interfaces": [{"mode": "promiscuous", "interface_range": "Ethernet1/1"}]}],
    )
    private_secondary = NetworkConfigModel(
        network_name="net2",
        network_mode="layer2",
        vlan_network_type="isolated",
        primary_network_id=30000,
        attach=[{"ip_address": "192.0.2.10", "interfaces": [{"mode": "pvlan_host", "interface_range": "Ethernet1/2"}]}],
    )
    secondary_trunk = NetworkConfigModel(
        network_name="net3",
        network_mode="layer2",
        vlan_network_type="community",
        primary_network_id=30000,
        attach=[{"ip_address": "192.0.2.10", "interfaces": [{"mode": "trunk_secondary", "interface_range": "Ethernet1/3"}]}],
    )

    assert private_primary.vlan_network_type == "privatePrimary"
    assert private_secondary.vlan_network_type == "privateSecondaryIsolated"
    assert private_secondary.primary_network_id == 30000
    assert secondary_trunk.attach[0].interfaces[0].mode == "trunk_secondary"


def test_manage_network_config_models_00318() -> None:
    """Verify omitted network_mode is validated using the same effective network_mode as payload construction."""
    with pytest.raises(ValidationError, match="vrf_name is required for layer3 and layer2WithVrf networks"):
        NetworkConfigModel.from_config(
            {
                "network_name": "net_no_vrf",
                "network_id": 30001,
                "vlan_id": 101,
            }
        )

    implicit_l3 = NetworkConfigModel.from_config(
        {
            "network_name": "net_with_vrf",
            "network_id": 30002,
            "vlan_id": 102,
            "vrf_name": "VRF_BLUE",
        }
    )
    explicit_l2 = NetworkConfigModel.from_config(
        {
            "network_name": "net_l2",
            "network_id": 30003,
            "vlan_id": 103,
            "network_mode": "layer2",
        }
    )
    attachment_only = NetworkConfigModel.from_config(
        {
            "network_name": "net_attach_only",
            "attach": [{"ip_address": "192.0.2.10"}],
        }
    )
    secondary_pvlan = NetworkConfigModel.from_config(
        {
            "network_name": "pvlan_community",
            "vlan_network_type": "community",
            "primary_network_id": 30000,
            "network_id": 30004,
        }
    )

    assert implicit_l3.network_mode == "layer3"
    assert explicit_l2.network_mode == "layer2"
    assert attachment_only.network_mode is None
    assert secondary_pvlan.network_mode == "layer2"


@pytest.mark.parametrize("model_cls", [NetworkConfigModel, NetworkParentConfigModel])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
def test_external_ui_definition_derives_layer2(model_cls, state):
    model = model_cls.from_config(
        {"network_name": "n", "vlan_id": 2454, "vlan_name": "AK_VLANEXT"},
        context={"state": state, "default_network_type": "externalConnectivity"},
    )
    assert model.network_mode == "layer2"


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
@pytest.mark.parametrize(
    "field,value",
    [
        ("network_mode", "layer3"),
        ("network_mode", "layer2WithVrf"),
        ("vrf_name", "V"),
        ("vrfName", "V"),
        ("gateway_ipv4_address", "10.0.0.1/24"),
        ("gatewayIpv4Address", "10.0.0.1/24"),
        ("gateway_ipv6_address", "2001:db8::1/64"),
        ("secondary_gateway_ipv4_collection", []),
        ("secondary_gateway_ipv6_collection", []),
        ("mtu", 9216),
        ("arp_suppression", False),
        ("vlan_intf_desc", "SVI"),
        ("routing_tag", 12345),
        ("dhcp_servers", []),
        ("loopback_id", 0),
        ("igmp_version", 3),
        ("trm_enable", False),
        ("ipv6_trm", False),
        ("netflow_enable", False),
        ("vlan_netflow_monitor", "MON"),
        ("interface_netflow_monitor", "MON"),
        ("gateway_on_border", False),
        ("x_connect", False),
        ("multicast_group_address", "239.1.1.1"),
        ("vlan_network_type", "primary"),
        ("primary_network_id", 30000),
        ("display_name", "OTHER"),
        ("network_type", "user_defined"),
    ],
)
def test_external_rejects_non_ui_definition_fields(state, field, value):
    with pytest.raises(ValidationError, match="External Networks support only L2 definitions"):
        NetworkConfigModel.from_config(
            {"network_name": "n", "vlan_id": 2454, field: value},
            context={"state": state, "default_network_type": "externalConnectivity", "defer_omitted_network_mode": state == "merged"},
        )


@pytest.mark.parametrize("state", ["gathered", "deleted"])
def test_external_selectors_do_not_require_ui_creation_fields(state):
    model = NetworkConfigModel.from_config({"network_name": "n"}, context={"state": state, "default_network_type": "externalConnectivity"})
    assert model.network_name == "n"
    assert model.vlan_id is None


def test_external_controller_readback_replays_without_vxlan_defaults():
    row = {
        "networkMode": "layer2",
        "vlanId": 2454,
        "displayName": "MyNetwork_30000",
        "networkStatus": "notApplicable",
        "networkName": "MyNetwork_30000",
        "networkId": 30000,
        "networkType": "externalConnectivity",
        "l2Data": {"vlanName": "AK_VLANEXT"},
        "fabricName": "AK-EXT",
        "vrfName": "NA",
    }
    existing = NDConfigCollection.from_api_response([row], NetworkBaseModel).get("MyNetwork_30000")
    assert isinstance(existing, ExternalConnectivityNetworkModel)
    assert isinstance(existing.l2_data, ExternalL2DataModel)
    assert existing.l3_data is None
    assert existing.to_payload() == {key: value for key, value in row.items() if key not in {"networkMode", "displayName", "networkStatus"}}
    replay = NetworkConfigModel.from_config(existing.to_gathered_config(), context={"state": "replaced", "default_network_type": "externalConnectivity"})
    assert replay.network_mode == "layer2"
    assert replay.vlan_id == 2454
    assert replay.vlan_name == "AK_VLANEXT"
    changed_identity = NetworkBaseModel.from_config({"network_name": "MyNetwork_30000", "network_type": "externalConnectivity", "network_id": 30001})
    assert not existing.get_diff(changed_identity, exclude_unset=True)


def test_manage_network_attachment_models_00320() -> None:
    """Verify interface validation payload accepts controller probe VLAN."""
    attachment = NetworkAttachmentValidateInterfaceModel(
        networkName="net1",
        switchId="FDO123",
        vlanId=-1,
        attach=True,
        interfaces=[TrunkInterfaceModel(interfaceRange="Ethernet1/3")],
    )
    payload = NetworkAttachmentValidateInterfacesPayloadModel(attachments=[attachment]).to_payload()

    assert payload == {
        "attachments": [
            {
                "networkName": "net1",
                "switchId": "FDO123",
                "vlanId": -1,
                "interfaces": [
                    {
                        "mode": "trunk",
                        "interfaceRange": "Ethernet1/3",
                        "nativeVlan": False,
                    }
                ],
                "attach": True,
            }
        ]
    }
