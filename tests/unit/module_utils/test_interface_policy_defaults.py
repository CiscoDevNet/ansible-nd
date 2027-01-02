# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Regression coverage for controller-sourced interface policy defaults."""

from unittest.mock import Mock

import pytest

from ansible_collections.cisco.nd.plugins.module_utils.interface_family_adapters import INTERFACE_FAMILY_ADAPTERS
from ansible_collections.cisco.nd.plugins.module_utils.interface_policy_defaults import InterfacePolicyDefaults, _normalize_defaults, _POLICY_TEMPLATES
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_routed_interface import NexusEthernetRoutedPolicyModel
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.loopback_interface import LoopbackInterfaceModel, NexusLoopbackPolicyModel
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.vpc_trunk_host_interface import TrunkVpcHostPolicyModel
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import NDConfigCollection


def _loopbacks(**policy):
    row = {
        "switchIp": "192.0.2.1",
        "interfaceName": "loopback10",
        "configData": {"networkOS": {"networkOSType": "nx-os", "policy": {"policyType": "loopback", **policy}}},
    }
    return NDConfigCollection.from_api_response(response_data=[row], model_class=LoopbackInterfaceModel)


def test_template_names_cover_the_managed_policy_registry():
    managed = {policy for family, adapter in INTERFACE_FAMILY_ADAPTERS.items() if family != "subinterface_unmanaged" for policy in adapter.policy_types}
    assert set(_POLICY_TEMPLATES) == managed


def test_defaults_use_read_validators_and_keep_only_declared_fields():
    policy = NexusEthernetRoutedPolicyModel.from_response({"policyType": "routedHost"})
    params = [
        {"name": "ADMIN_STATE", "defaultValue": "false"},
        {"name": "routingTag", "defaultValue": 12345},
        {"name": "mtu", "metaProperties": {"defaultValue": "9000"}},
        {"name": "ipRedirects", "defaultValue": False},
        {"name": "netflow", "defaultValue": None},
        {"name": "policyType", "defaultValue": "routedHost"},
        {"name": "ptp", "defaultValue": False},
        {"name": "speed", "metaProperties": "invalid"},
        None,
    ]
    assert _normalize_defaults(policy, params) == {"adminState": False, "routingTag": "12345", "mtu": 9000, "ipRedirects": False}


@pytest.mark.parametrize("names", [("allowedVlans",), ("peer1AllowedVlans", "peer2AllowedVlans")])
def test_vpc_defaults_use_per_peer_dump_without_changing_payload(names):
    policy = TrunkVpcHostPolicyModel.from_response({"policyType": "trunkVpcHost", "allowedVlans": "all", "peerSwitchId": "SERIAL2"})
    payload = policy.to_payload()
    defaults = _normalize_defaults(policy, [{"name": name, "defaultValue": "all"} for name in names])
    assert defaults == {"peer1AllowedVlans": "all", "peer2AllowedVlans": "all"}
    policy.set_reverse_diff_defaults(defaults)
    assert policy.to_reverse_diff_dict() == {"policyType": "trunkVpcHost", "peer1MemberPorts": [], "peer2MemberPorts": []}
    assert policy.to_payload() == payload


@pytest.mark.parametrize(
    "response", [RuntimeError("unavailable"), {}, {"parameters": "invalid"}, {"parameters": [{"name": "routeMapTag", "defaultValue": True}]}]
)
def test_missing_or_invalid_default_cannot_hide_a_reset(response):
    request = Mock(side_effect=[response])
    cache = InterfacePolicyDefaults(request)
    before, proposed = _loopbacks(routeMapTag=12345), _loopbacks()
    for _attempt in range(2):
        cache.prepare(before, proposed)
        assert before.get_diff_config(next(iter(proposed))) == "changed"
    request.assert_called_once()


def test_defaults_are_scoped_to_one_execution_and_cached_replay():
    request = Mock(return_value={"parameters": [{"name": "routeMapTag", "defaultValue": 0}]})
    cache = InterfacePolicyDefaults(request)
    blocked = Mock(side_effect=AssertionError("replay cannot fetch"))
    original_defaults = NexusLoopbackPolicyModel.reverse_diff_defaults.copy()
    before, proposed = _loopbacks(routeMapTag=0), _loopbacks()
    cache.prepare(before, proposed)
    assert before.get_diff_config(next(iter(proposed))) == "no_diff"
    replay = cache.cached_copy(blocked)
    before = _loopbacks(routeMapTag=0)
    replay.prepare(before, proposed)
    assert before.get_diff_config(next(iter(proposed))) == "no_diff"
    blocked.assert_not_called()
    request.assert_called_once()

    # The new schema removed the tag default. Do not carry it forward from either cache or class.
    request.return_value = {"parameters": [{"name": "adminState", "defaultValue": True}]}
    InterfacePolicyDefaults(request).prepare(before, proposed)
    assert request.call_count == 2
    assert before.get_diff_config(next(iter(proposed))) == "changed"
    assert NexusLoopbackPolicyModel.reverse_diff_defaults == original_defaults


def test_creates_and_explicit_values_need_no_schema_and_keep_forward_diff():
    request = Mock()
    cache = InterfacePolicyDefaults(request)
    before, proposed = _loopbacks(routeMapTag=12345), _loopbacks(routeMapTag=0)
    cache.prepare(NDConfigCollection(model_class=LoopbackInterfaceModel), proposed)
    cache.prepare(before, proposed)
    request.assert_not_called()
    assert before.get_diff_config(next(iter(proposed))) == "changed"


def test_cache_is_keyed_by_policy_type():
    request = Mock(side_effect=[{"parameters": [{"name": "adminState", "defaultValue": state}]} for state in (True, False)])
    cache = InterfacePolicyDefaults(request)
    for policy_type, state in [("loopback", True), ("ipfmLoopback", False), ("loopback", True)]:
        before = _loopbacks(policyType=policy_type, adminState=state)
        proposed = _loopbacks(policyType=policy_type)
        cache.prepare(before, proposed)
        assert before.get_diff_config(next(iter(proposed))) == "no_diff"
    assert [call.kwargs["path"] for call in request.call_args_list] == [
        "/api/v1/manage/configTemplates/int_loopback/parameters",
        "/api/v1/manage/configTemplates/int_ipfm_loopback/parameters",
    ]


def test_unknown_template_keeps_offline_behavior(monkeypatch):
    monkeypatch.delitem(_POLICY_TEMPLATES, "loopback")
    request = Mock()
    before, proposed = _loopbacks(routeMapTag=12345), _loopbacks()
    InterfacePolicyDefaults(request).prepare(before, proposed)
    request.assert_not_called()
    assert before.get_diff_config(next(iter(proposed))) == "no_diff"
