# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""VRF sparse intent, authoritative clears, and VXLAN transition regressions."""

from __future__ import annotations

from copy import deepcopy
from urllib.parse import parse_qs, urlsplit

import pytest
from ansible.module_utils.common.arg_spec import ArgumentSpecValidator

from ansible_collections.cisco.nd.plugins.module_utils.common.exceptions import NDStateMachineError
from ansible_collections.cisco.nd.plugins.module_utils.common.pydantic_compat import ValidationError
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.config_models import (
    VrfChildConfigModel,
    VrfConfigModel,
    VrfParentConfigModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.vrf_data_models import VrfDataModel
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.staged_state_helpers import prepare_crud_state
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_argument_specs import vrf_parent_argument_spec, vrf_standalone_argument_spec
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.strategies.child_vrf import ChildVrfStrategy
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.strategies.multicluster_parent_vrf import MulticlusterParentVrfStrategy
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.strategies.multisite_parent_vrf import MultisiteParentVrfStrategy
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.strategies.standalone_vrf import StandaloneVrfStrategy
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_workflow_coordinator import VrfWorkflowCoordinator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrfs import NDVrfOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.capabilities import VrfWriteCapabilities
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend

VPN_ROUTE_TARGETS = {
    "routeTargetImport": "import_vpn_rt",
    "routeTargetExport": "export_vpn_rt",
    "evpnRouteTargetImport": "import_evpn_rt",
    "evpnRouteTargetExport": "export_evpn_rt",
}
MVPN_ROUTE_TARGETS = {"mvpnRouteTargetImport": "import_mvpn_rt", "mvpnRouteTargetExport": "export_mvpn_rt"}
ROUTE_TARGETS = VPN_ROUTE_TARGETS | MVPN_ROUTE_TARGETS
VRF_TEXT_FIELDS = {"vrfVlanName": "vrf_vlan_name", "vrfInterfaceDescription": "vrf_intf_desc", "vrfDescription": "vrf_description"}
AI_TYPES = ("aimlVxlanIbgp", "aimlVxlanEbgp")


class _Module:
    def __init__(self, params, check_mode):
        self.params = params
        self.check_mode = check_mode
        self._verbosity = 0

    @staticmethod
    def fail_json(**kwargs):
        raise AssertionError(kwargs)


@pytest.fixture
def vrf_controller(monkeypatch):
    """Model standalone replacement, parent retention, and omitted empty lists."""
    controller = {
        "row": {
            "fabricName": "FAB",
            "vrfName": "BLUE",
            "vrfType": "vxlan",
            "vrfId": 50000,
            "vlanId": 2001,
            "coreData": {
                "mtu": 9000,
                "routingTag": 23456,
                "maxBgpPaths": 4,
                "maxIbgpPaths": 8,
                "ipv6LinkLocal": False,
                "disableRtAuto": True,
                "vrfRouteMap": "CUSTOM-V4",
                "v6VrfRouteMap": "CUSTOM-V6",
                "vrfVlanName": "BLUE_VLAN",
                "vrfInterfaceDescription": "BLUE_SVI",
                "vrfDescription": "BLUE_DESCRIPTION",
                "routeTargetImport": ["65000:1"],
                "routeTargetExport": ["65000:2"],
                "evpnRouteTargetImport": ["65000:3"],
                "evpnRouteTargetExport": ["65000:4"],
            },
        },
        "reads": 0,
        "writes": [],
    }

    def query_all(_orchestrator, **_kwargs):
        controller["reads"] += 1
        return [deepcopy(controller["row"])] if controller["row"] is not None else []

    def request(_orchestrator, **kwargs):
        controller["writes"].append(deepcopy(kwargs))
        payload = deepcopy(kwargs["data"])
        if "vrfs" in payload:
            payload = payload["vrfs"][0]
        current = controller["row"] or {}
        core_update = payload.pop("coreData", {})
        if not _orchestrator.strategy.is_parent and not _orchestrator.strategy.is_child:
            core = core_update
            current["fabricData"] = payload.get("fabricData", {})
        else:
            core = {**current.get("coreData", {}), **core_update}
        current.update(payload)
        current["coreData"] = {key: value for key, value in core.items() if value not in (None, "", [])}
        trm = (current.get("fabricData") or {}).get("trmData")
        if isinstance(trm, dict):
            if current["vrfType"] in ("aimlVxlanIbgp", "aimlVxlanEbgp"):
                for key in MVPN_ROUTE_TARGETS:
                    if trm.get(key) in (None, []):
                        trm.pop(key, None)
            for key in ("ipv4Trm", "ipv6Trm", "v4RpAbsent", "v4RpExternal", "v6RpAbsent", "v6RpExternal", "trmOnBgw", "mvpnInterAs"):
                if key == controller.get("omit_unsent_rp_external"):
                    continue
                trm.setdefault(key, False)
        controller["row"] = current
        return {}

    monkeypatch.setattr(NDVrfOrchestrator, "query_all", query_all)
    monkeypatch.setattr(NDVrfOrchestrator, "_request", request)
    return controller


def _run(strategy, entry, state="merged", check_mode=False, version="4.3.1.175", *, check_fabric_features=False):
    spec = {**vrf_parent_argument_spec(), **vrf_standalone_argument_spec()}
    accepted = ArgumentSpecValidator({"config": {"type": "list", "elements": "dict", "options": spec}}).validate({"config": [entry]})
    assert not accepted.error_messages
    module = _Module({"fabric_name": "FAB", "state": state, "config": accepted.validated_parameters["config"]}, check_mode)
    coordinator = VrfWorkflowCoordinator(module, strategy)
    coordinator._controller_version = version
    model = VrfParentConfigModel if strategy.is_parent else VrfChildConfigModel if strategy.is_child else VrfConfigModel
    if strategy.is_child:
        module.params["config"][0]["fabric_name"] = strategy.fabric_name
    args = {**module.params, "config": coordinator._parse_config(module.params["config"], model, state)}
    if strategy.is_child:
        args["config"][0]["vrf_name"] = entry["vrf_name"]
    sm, original_config, original_state = coordinator._new_state_machine(args, strategy)
    try:
        prepare_crud_state(sm, state)
        if check_fabric_features:
            coordinator._preflight_fabric_features(sm, args, strategy)
        sm.manage_state()
        return sm
    finally:
        coordinator._restore_state_machine_params(original_config, original_state)


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("exists", [False, True])
@pytest.mark.parametrize("version", ["4.2.1.10", None, "unknown", "4.3.0.1"])
@pytest.mark.parametrize(
    "strategy_cls,field,value",
    [
        (StandaloneVrfStrategy, "route_distinguisher_id", 0),
        (StandaloneVrfStrategy, "enable_vrf_vpn_route_leaking", False),
        (MultisiteParentVrfStrategy, "route_distinguisher_id", 0),
        (ChildVrfStrategy, "enable_vrf_vpn_route_leaking", False),
        (MulticlusterParentVrfStrategy, "route_distinguisher_id", 0),
    ],
)
def test_unsupported_explicit_release_fields_fail_before_inventory_or_write(strategy_cls, field, value, version, state, check_mode, exists, vrf_controller):
    strategy = strategy_cls(fabric_name="FAB", fabric_data={"managementType": "vxlan" if strategy_cls is MulticlusterParentVrfStrategy else "vxlanIbgp"})
    if not exists:
        vrf_controller["row"] = None
    with pytest.raises(ValueError, match=field + ".*requires ND 4.3.1"):
        _run(strategy, {"vrf_name": "BLUE", field: value}, state, check_mode, version)
    assert not vrf_controller["reads"]
    assert not vrf_controller["writes"]


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("version", ["4.2.1.10", None])
@pytest.mark.parametrize("strategy_cls", [StandaloneVrfStrategy, MultisiteParentVrfStrategy, MulticlusterParentVrfStrategy, ChildVrfStrategy])
def test_omitted_unsupported_fields_do_not_diff_or_leak_into_writes(strategy_cls, version, state, vrf_controller):
    strategy = strategy_cls(fabric_name="FAB", fabric_data={"managementType": "vxlan" if "Parent" in strategy_cls.__name__ else "vxlanIbgp"})
    vrf_controller["row"] = None
    seed = {"vrf_name": "BLUE", "vrf_id": 50000}
    _run(strategy, seed, state, version=version)
    # An older or unknown API can still echo fields that this workflow cannot write.
    vrf_controller["row"].setdefault("coreData", {})["routeDistinguisherId"] = 73
    vrf_controller["row"].setdefault("fabricData", {})["enableVrfVpnRouteLeaking"] = True
    observed = deepcopy(vrf_controller["row"])
    for check_mode in (False, True):
        sm = _run(strategy, seed, state, check_mode, version)
        assert not len(sm.sent)
        gathered = next(iter(sm.before)).to_gathered_config()
        assert gathered["route_distinguisher_id"] == 73
        assert gathered["enable_vrf_vpn_route_leaking"] is True
    assert vrf_controller["row"] == observed
    for call in vrf_controller["writes"]:
        payload = call["data"].get("vrfs", [call["data"]])[0]
        assert "routeDistinguisherId" not in payload.get("coreData", {})
        assert "enableVrfVpnRouteLeaking" not in payload.get("fabricData", {})


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("strategy_cls,cluster_name", [(StandaloneVrfStrategy, None), (ChildVrfStrategy, None), (ChildVrfStrategy, "REMOTE")])
def test_supported_explicit_false_disables_leaking_and_converges(strategy_cls, cluster_name, state, vrf_controller):
    strategy = strategy_cls(fabric_name="FAB", fabric_data={"managementType": "vxlanIbgp", "clusterName": cluster_name})
    vrf_controller["row"] = None
    _run(strategy, {"vrf_name": "BLUE", "enable_vrf_vpn_route_leaking": True}, state)
    writes = len(vrf_controller["writes"])
    for index, check_mode in enumerate((True, False, False, True)):
        sm = _run(strategy, {"vrf_name": "BLUE", "enable_vrf_vpn_route_leaking": False}, state, check_mode)
        assert bool(len(sm.sent)) is (index < 2)
        assert len(vrf_controller["writes"]) == writes + (index > 0)
    assert vrf_controller["writes"][-1]["data"]["fabricData"]["enableVrfVpnRouteLeaking"] is False
    endpoint = urlsplit(vrf_controller["writes"][-1]["path"])
    assert endpoint.path == "/api/v1/manage/fabrics/FAB/vrfs/BLUE"
    assert parse_qs(endpoint.query) == ({"clusterName": [cluster_name]} if cluster_name else {})


@pytest.mark.parametrize("state", ["replaced", "overridden", "staged"])
def test_supported_leaking_omission_restores_controller_default(state, vrf_controller):
    strategy = StandaloneVrfStrategy(fabric_name="FAB", fabric_data={"managementType": "vxlanIbgp"})
    vrf_controller["row"] = None
    _run(strategy, {"vrf_name": "BLUE", "enable_vrf_vpn_route_leaking": True})
    for index, check_mode in enumerate((True, False, False, True)):
        sm = _run(strategy, {"vrf_name": "BLUE"}, state, check_mode)
        assert bool(len(sm.sent)) is (index < 2)
    assert vrf_controller["row"].get("fabricData", {}).get("enableVrfVpnRouteLeaking", False) is False


@pytest.mark.parametrize("version", [None, "4.2.1.10"])
@pytest.mark.parametrize("section,field,value", [("coreData", "routeDistinguisherId", 0), ("fabricData", "enableVrfVpnRouteLeaking", False)])
def test_direct_payload_builder_rejects_unprepared_unsupported_intent(version, section, field, value):
    rest = RestSend({"state": "merged"})
    rest.controller_version = version
    strategy = StandaloneVrfStrategy(fabric_name="FAB", fabric_data={"managementType": "vxlanIbgp"})
    orchestrator = NDVrfOrchestrator(rest_send=rest, strategy=strategy)
    model = VrfDataModel.from_response({"fabricName": "FAB", "vrfName": "BLUE", "vrfType": "vxlanIbgp", section: {field: value}})
    original = model.model_dump()
    with pytest.raises(ValueError, match="requires ND 4.3.1"):
        orchestrator._create_or_update_payload(model)
    assert model.model_dump() == original
    assert model.write_capabilities is None


@pytest.mark.parametrize("state", ["gathered", "deleted"])
def test_release_gates_do_not_apply_to_read_or_delete_selectors(state, monkeypatch):
    rest = RestSend({"state": state})
    strategy = StandaloneVrfStrategy(fabric_name="FAB", fabric_data={"managementType": "vxlanIbgp"})
    orchestrator = NDVrfOrchestrator(rest_send=rest, strategy=strategy)
    monkeypatch.setattr(RestSend, "controller_version", property(lambda _self: pytest.fail("Read/delete must not look up release capability")))
    prepared = orchestrator.prepare_config_data([{"vrf_name": "BLUE", "route_distinguisher_id": 0, "enable_vrf_vpn_route_leaking": False}])
    assert prepared[0]["vrf_name"] == "BLUE"


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("strategy_cls", [StandaloneVrfStrategy, MultisiteParentVrfStrategy, MulticlusterParentVrfStrategy])
@pytest.mark.parametrize("rd_id", [0, 65535])
def test_supported_rd_boundaries_survive_create_update_and_repeat(strategy_cls, state, rd_id, vrf_controller):
    strategy = strategy_cls(
        fabric_name="FAB",
        fabric_data={
            "managementType": "vxlanCampus" if strategy_cls is StandaloneVrfStrategy else "vxlan",
            "members": [{"fabricName": "CHILD", "fabricState": "member", "clusterName": "REMOTE"}],
        },
    )
    vrf_controller["row"] = None
    entry = {"vrf_name": "BLUE", "route_distinguisher_id": rd_id}
    for index, check_mode in enumerate((True, False, False, True)):
        sm = _run(strategy, entry, state, check_mode)
        assert bool(len(sm.sent)) is (index < 2)
        assert len(vrf_controller["writes"]) == (index > 0)
    assert vrf_controller["row"]["coreData"]["routeDistinguisherId"] == rd_id
    updated = 65535 if rd_id == 0 else 0
    for index, check_mode in enumerate((True, False, False, True)):
        sm = _run(strategy, {"vrf_name": "BLUE", "route_distinguisher_id": updated}, state, check_mode)
        assert bool(len(sm.sent)) is (index < 2)
        assert len(vrf_controller["writes"]) == (1 if index == 0 else 2)
    assert vrf_controller["row"]["coreData"]["routeDistinguisherId"] == updated
    prefix = "/api/v1/oneManage/manage" if strategy.is_multicluster else "/api/v1/manage"
    assert vrf_controller["writes"][0]["path"] == f"{prefix}/fabrics/FAB/vrfs"
    assert vrf_controller["writes"][1]["path"] == f"{prefix}/fabrics/FAB/vrfs/BLUE"
    for request, expected in zip(vrf_controller["writes"], (rd_id, updated)):
        payload = request["data"].get("vrfs", [request["data"]])[0]
        assert payload["coreData"]["routeDistinguisherId"] == expected
        if strategy.is_parent:
            assert not payload.get("fabricData")


@pytest.mark.parametrize(
    "version,supported", [(None, False), ("unknown", False), ("4.2.1.10", False), ("4.3.0.1", False), ("4.3.1.175", True), ("5.0.1", True)]
)
def test_vrf_release_capability_uses_the_controller_release(version, supported):
    policy = VrfWriteCapabilities(version)
    assert policy.supported is supported
    config = {"route_distinguisher_id": 0, "enable_vrf_vpn_route_leaking": False}
    if supported:
        policy.validate_config(config, "FAB")
    else:
        with pytest.raises(ValueError, match="requires ND 4.3.1"):
            policy.validate_config(config, "FAB")


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("parent_cls", [MultisiteParentVrfStrategy, MulticlusterParentVrfStrategy])
@pytest.mark.parametrize("version", ["4.2.1.10", None])
def test_child_release_guard_precedes_parent_writes_even_for_explicit_false(parent_cls, version, state, check_mode, monkeypatch, vrf_controller):
    member = {"fabricName": "CHILD", "managementType": "vxlanIbgp", "fabricState": "member"}
    if parent_cls is MulticlusterParentVrfStrategy:
        member["clusterName"] = "REMOTE"
    strategy = parent_cls(fabric_name="FAB", fabric_data={"managementType": "vxlan", "members": [member]})
    args = {
        "fabric_name": "FAB",
        "state": state,
        "config": [{"vrf_name": "BLUE", "child_fabric_config": [{"fabric_name": "CHILD", "enable_vrf_vpn_route_leaking": False}]}],
    }
    module = _Module(deepcopy(args), check_mode)
    coordinator = VrfWorkflowCoordinator(module, strategy)
    coordinator._controller_version = version

    def rest_send(params):
        rest = RestSend(params)
        rest.controller_version = version
        return rest

    parent_calls = []
    monkeypatch.setattr(coordinator, "_new_rest_send", rest_send)
    monkeypatch.setattr(coordinator, "_run_state_machine_with_attachments", lambda *_args, **_kwargs: parent_calls.append(True))
    with pytest.raises(ValueError, match="enable_vrf_vpn_route_leaking.*requires ND 4.3.1"):
        coordinator._handle_parent_workflow(args, strategy.fabric_type)
    assert not parent_calls
    assert not vrf_controller["reads"]
    assert not vrf_controller["writes"]
    assert module.params == args


@pytest.mark.parametrize("version", [None, "4.2.1.10", "4.3.1.175"])
def test_workflow_version_lookup_does_not_scale_with_vrfs_or_child_tasks(version, monkeypatch, vrf_controller):
    strategy = StandaloneVrfStrategy(fabric_name="FAB", fabric_data={"managementType": "vxlanIbgp"})
    module = _Module({"fabric_name": "FAB", "state": "merged", "config": []}, False)
    coordinator = VrfWorkflowCoordinator(module, strategy)
    calls = []

    def get_version(_sender):
        calls.append(True)
        return version

    monkeypatch.setattr("ansible_collections.cisco.nd.plugins.module_utils.rest.sender_nd.Sender.get_version", get_version)
    strategies = [
        strategy,
        ChildVrfStrategy(fabric_name="CHILD", fabric_data={"clusterName": "REMOTE", "managementType": "vxlanIbgp"}),
        MultisiteParentVrfStrategy(fabric_name="FAB", fabric_data={"managementType": "vxlan"}),
    ]
    for active_strategy in strategies:
        _sm, original_config, original_state = coordinator._new_state_machine({"state": "merged", "config": [{"vrf_name": "BLUE"}]}, active_strategy)
        coordinator._restore_state_machine_params(original_config, original_state)
    assert len(calls) == 1


@pytest.mark.parametrize("strategy_cls", [MultisiteParentVrfStrategy, MulticlusterParentVrfStrategy])
@pytest.mark.parametrize(
    "entry",
    [
        {"vrf_name": "BLUE"},
        {"vrf_name": "BLUE", "v6_redist_direct_rmap": "UPDATED-V6"},
        {"vrf_name": "BLUE", "child_fabric_config": [{"fabric_name": "CHILD", "bgp_log_neighbor_change": True}]},
    ],
)
def test_parent_merged_preserves_unrequested_core_fields(strategy_cls, entry, vrf_controller):
    strategy = strategy_cls(fabric_name="FAB", fabric_data={"managementType": "vxlan"})
    before = deepcopy(vrf_controller["row"])
    expected = deepcopy(before["coreData"])
    if "v6_redist_direct_rmap" in entry:
        expected["v6VrfRouteMap"] = "UPDATED-V6"
    changes = "v6_redist_direct_rmap" in entry
    for index, check_mode in enumerate((True, False, False, True)):
        sm = _run(strategy, entry, check_mode=check_mode)
        assert bool(len(sm.sent)) is (changes and index < 2)
        assert vrf_controller["reads"] == index + 1
        assert len(vrf_controller["writes"]) == (1 if changes and index > 0 else 0)
    assert vrf_controller["row"]["coreData"] == expected
    assert before["coreData"]["mtu"] == 9000


@pytest.mark.parametrize("vrf_type", ["vxlanIbgp", "aimlVxlanIbgp", "aimlVxlanEbgp"])
@pytest.mark.parametrize(
    "state,existing,explicit_v6,expected_v6",
    [
        ("merged", False, None, "UPDATED-V4"),
        ("staged", False, None, "UPDATED-V4"),
        ("merged", True, None, "CUSTOM-V6"),
        ("merged", True, "EXPLICIT-V6", "EXPLICIT-V6"),
        ("replaced", True, None, "UPDATED-V4"),
        ("overridden", True, None, "UPDATED-V4"),
        ("staged", True, None, "UPDATED-V4"),
        ("staged", True, "EXPLICIT-V6", "EXPLICIT-V6"),
    ],
)
def test_vxlan_ipv6_route_map_fallback_and_saved_override(vrf_type, state, existing, explicit_v6, expected_v6, vrf_controller):
    strategy = StandaloneVrfStrategy(fabric_name="FAB", fabric_data={"managementType": vrf_type})
    if not existing:
        vrf_controller["row"] = None
    else:
        vrf_controller["row"]["vrfType"] = vrf_type
    entry = {"vrf_name": "BLUE", "vrf_id": 50000, "vlan_id": 2001, "redist_direct_rmap": "UPDATED-V4"}
    if explicit_v6 is not None:
        entry["v6_redist_direct_rmap"] = explicit_v6

    assert _run(strategy, entry, state, check_mode=True).output.format()["changed"] is True
    assert not vrf_controller["writes"]
    assert _run(strategy, entry, state).output.format()["changed"] is True
    (write,) = vrf_controller["writes"]
    payload = write["data"].get("vrfs", [write["data"]])[0]
    for core in (payload["coreData"], vrf_controller["row"]["coreData"]):
        assert core["vrfRouteMap"] == "UPDATED-V4"
        assert core["v6VrfRouteMap"] == expected_v6
    assert _run(strategy, entry, state).output.format()["changed"] is False
    assert len(vrf_controller["writes"]) == 1


@pytest.mark.parametrize("strategy_cls", [StandaloneVrfStrategy, MultisiteParentVrfStrategy, MulticlusterParentVrfStrategy])
@pytest.mark.parametrize(
    "field,value,wire",
    [
        ("vrf_int_mtu", 9216, "mtu"),
        ("loopback_route_tag", 12345, "routingTag"),
        ("max_bgp_paths", 1, "maxBgpPaths"),
        ("max_ibgp_paths", 2, "maxIbgpPaths"),
        ("ipv6_linklocal_enable", True, "ipv6LinkLocal"),
        ("disable_rt_auto", False, "disableRtAuto"),
        ("redist_direct_rmap", "FABRIC-RMAP-REDIST-SUBNET", "vrfRouteMap"),
        ("v6_redist_direct_rmap", "FABRIC-RMAP-REDIST-SUBNET", "v6VrfRouteMap"),
        ("import_vpn_rt", [], "routeTargetImport"),
        ("export_vpn_rt", [], "routeTargetExport"),
        ("import_evpn_rt", [], "evpnRouteTargetImport"),
        ("export_evpn_rt", [], "evpnRouteTargetExport"),
    ],
)
def test_merged_explicit_defaults_and_clears_remain_managed(strategy_cls, field, value, wire, vrf_controller):
    strategy = strategy_cls(fabric_name="FAB", fabric_data={"managementType": "vxlan" if strategy_cls is not StandaloneVrfStrategy else "vxlanIbgp"})
    vrf_controller["row"]["vrfType"] = "vxlan" if strategy.is_parent else "vxlanIbgp"
    before = deepcopy(vrf_controller["row"]["coreData"])
    for index, check_mode in enumerate((True, False, False, True)):
        sm = _run(strategy, {"vrf_name": "BLUE", field: value}, check_mode=check_mode)
        assert bool(len(sm.sent)) is (index < 2)
        assert vrf_controller["reads"] == index + 1
        assert len(vrf_controller["writes"]) == (0 if index == 0 else 1)
    assert vrf_controller["writes"][0]["data"]["coreData"][wire] == value
    expected = {key: item for key, item in {**before, wire: value}.items() if item not in (None, "", [])}
    assert vrf_controller["row"]["coreData"] == expected


@pytest.mark.parametrize("strategy_cls", [StandaloneVrfStrategy, MultisiteParentVrfStrategy, MulticlusterParentVrfStrategy])
@pytest.mark.parametrize("state", ["replaced", "overridden", "staged"])
@pytest.mark.parametrize("empty_readback", ["omitted", "empty", "null"])
def test_authoritative_route_target_clear_converges(strategy_cls, state, empty_readback, vrf_controller):
    strategy = strategy_cls(fabric_name="FAB", fabric_data={"managementType": "vxlan" if strategy_cls is not StandaloneVrfStrategy else "vxlanIbgp"})
    vrf_controller["row"]["vrfType"] = "vxlan" if strategy.is_parent else "vxlanIbgp"
    entry = {"vrf_name": "BLUE", "vrf_vlan_name": "BLUE_VLAN", "vrf_intf_desc": "BLUE_SVI", "vrf_description": "UPDATED"}
    fields = {
        "routeTargetImport": [],
        "routeTargetExport": [],
        "evpnRouteTargetImport": [],
        "evpnRouteTargetExport": [],
    }
    for index, check_mode in enumerate((True, False, False, True)):
        sm = _run(strategy, entry, state, check_mode)
        assert bool(len(sm.sent)) is (index < 2)
        assert vrf_controller["reads"] == index + 1
        assert len(vrf_controller["writes"]) == (0 if index == 0 else 1)
        if index == 1:
            payload = vrf_controller["writes"][0]["data"]
            assert all(payload["coreData"][key] == value for key, value in fields.items())
            assert payload["vrfId"] == 50000
            assert all(key not in vrf_controller["row"]["coreData"] for key in fields)
            if empty_readback != "omitted":
                vrf_controller["row"]["coreData"].update({key: None if empty_readback == "null" else value for key, value in fields.items()})
    assert vrf_controller["row"]["coreData"]["vrfDescription"] == "UPDATED"


def _route_targets(data):
    core = data.get("coreData", {})
    trm = data.get("fabricData", {}).get("trmData", {})
    return {key: core[key] for key in VPN_ROUTE_TARGETS if key in core} | {key: trm[key] for key in MVPN_ROUTE_TARGETS if key in trm}


def _ai_vrf_entry():
    return {
        "vrf_name": "BLUE",
        "vrf_id": 51001,
        "vlan_id": 3101,
        "l3vni_wo_vlan": False,
        "attach": [],
        "trm_enable": True,
        "no_rp": True,
        "underlay_mcast_ip": "239.1.1.0",
    }


@pytest.mark.parametrize("vrf_type", ["aimlVxlanIbgp", "aimlVxlanEbgp"])
@pytest.mark.parametrize("state", ["staged", "replaced", "overridden"])
@pytest.mark.parametrize("custom_route_targets", [False, True])
def test_ai_authoritative_replay_matches_omitted_empty_route_targets(vrf_type, state, custom_route_targets, vrf_controller):
    strategy = StandaloneVrfStrategy(fabric_name="FAB", fabric_data={"managementType": vrf_type})
    vrf_controller["row"] = None
    entry = _ai_vrf_entry()
    populated = {key: [f"65000:{index}"] for index, key in enumerate(ROUTE_TARGETS, 1)} if custom_route_targets else {}
    seed = {**entry, **{ROUTE_TARGETS[key]: value for key, value in populated.items()}}

    assert _run(strategy, seed, state).output.format()["changed"] is True
    assert vrf_controller["row"]["vrfType"] == vrf_type
    assert _route_targets(vrf_controller["row"]) == populated
    vrf_controller["writes"].clear()

    assert _run(strategy, seed, state).output.format()["changed"] is False
    assert not vrf_controller["writes"]

    preview = _run(strategy, entry, state, check_mode=True)
    assert preview.output.format()["changed"] is custom_route_targets
    assert not vrf_controller["writes"]

    result = _run(strategy, entry, state)
    assert result.output.format()["changed"] is custom_route_targets
    if custom_route_targets:
        (write,) = vrf_controller["writes"]
        assert _route_targets(write["data"]) == dict.fromkeys(ROUTE_TARGETS, [])
        vrf_controller["writes"].clear()
    assert not _route_targets(vrf_controller["row"])

    assert _run(strategy, entry, state).output.format()["changed"] is False
    assert not vrf_controller["writes"]


@pytest.mark.parametrize("vrf_type", ["aimlVxlanIbgp", "aimlVxlanEbgp"])
def test_ai_sparse_merged_update_preserves_route_targets(vrf_type, vrf_controller):
    strategy = StandaloneVrfStrategy(fabric_name="FAB", fabric_data={"managementType": vrf_type})
    vrf_controller["row"] = None
    saved = {key: [f"65000:{index}"] for index, key in enumerate(ROUTE_TARGETS, 1)}
    seed = {**_ai_vrf_entry(), **{ROUTE_TARGETS[key]: value for key, value in saved.items()}}
    assert _run(strategy, seed, "staged").output.format()["changed"] is True
    assert _route_targets(vrf_controller["row"]) == saved
    vrf_controller["writes"].clear()
    entry = {"vrf_name": "BLUE", "vrf_description": "UPDATED"}

    assert _run(strategy, entry).output.format()["changed"] is True
    (write,) = vrf_controller["writes"]
    assert _route_targets(write["data"]) == saved
    assert _route_targets(vrf_controller["row"]) == saved
    vrf_controller["writes"].clear()
    assert _run(strategy, entry).output.format()["changed"] is False
    assert not vrf_controller["writes"]


@pytest.mark.parametrize("vrf_type", ["aimlVxlanIbgp", "aimlVxlanEbgp"])
@pytest.mark.parametrize("empty_lists", [{}, dict.fromkeys(ROUTE_TARGETS, []), dict.fromkeys(ROUTE_TARGETS)])
def test_ai_vrf_route_target_normalization_is_full_comparison_only(vrf_type, empty_lists):
    model = VrfDataModel.from_response(
        {
            "fabricName": "FAB",
            "vrfName": "BLUE",
            "vrfType": vrf_type,
            "coreData": {"maxBgpPaths": 1, **{key: empty_lists[key] for key in VPN_ROUTE_TARGETS if key in empty_lists}},
            "fabricData": {"trmData": {"ipv4Trm": True, **{key: empty_lists[key] for key in MVPN_ROUTE_TARGETS if key in empty_lists}}},
        }
    )
    payload = model.to_payload()
    sparse = model.to_diff_dict(exclude_unset=True)
    diff = model.to_diff_dict()
    assert _route_targets(diff) == dict.fromkeys(ROUTE_TARGETS, [])
    assert set(diff["coreData"]) == {"maxBgpPaths", *VPN_ROUTE_TARGETS, *VRF_TEXT_FIELDS}
    assert not VRF_TEXT_FIELDS.keys() & sparse["coreData"].keys()
    assert set(diff["fabricData"]["trmData"]) == {"ipv4Trm", *MVPN_ROUTE_TARGETS}
    assert _route_targets(sparse) == empty_lists
    assert model.to_payload() == payload


@pytest.mark.parametrize("state", ["replaced", "overridden", "staged"])
def test_standalone_authoritative_text_reset_uses_omission(state, vrf_controller):
    strategy = StandaloneVrfStrategy(fabric_name="FAB", fabric_data={"managementType": "vxlanIbgp"})
    vrf_controller["row"]["vrfType"] = "vxlanIbgp"
    text_fields = {"vrfVlanName", "vrfInterfaceDescription", "vrfDescription"}
    for index, check_mode in enumerate((True, False, False, True)):
        sm = _run(strategy, {"vrf_name": "BLUE"}, state, check_mode)
        assert bool(len(sm.sent)) is (index < 2)
        assert vrf_controller["reads"] == index + 1
        assert len(vrf_controller["writes"]) == (0 if index == 0 else 1)
    payload = vrf_controller["writes"][0]["data"]
    assert not text_fields.intersection(payload.get("coreData", {}))
    assert not text_fields.intersection(vrf_controller["row"].get("coreData", {}))


@pytest.mark.parametrize("vrf_type", AI_TYPES)
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_ai_vrf_repeated_text_clear_matches_omitted_readback(vrf_type, state, vrf_controller):
    strategy = StandaloneVrfStrategy(fabric_name="FAB", fabric_data={"managementType": vrf_type})
    vrf_controller["row"]["vrfType"] = vrf_type
    entry = {"vrf_name": "BLUE", **dict.fromkeys(VRF_TEXT_FIELDS.values(), "")}
    if state == "merged":
        assert _run(strategy, {"vrf_name": "BLUE"}, state).output.format()["changed"] is False
        assert VRF_TEXT_FIELDS.keys() <= vrf_controller["row"]["coreData"].keys()
    assert _run(strategy, entry, state, check_mode=True).output.format()["changed"] is True
    assert not vrf_controller["writes"]
    assert _run(strategy, entry, state).output.format()["changed"] is True
    (write,) = vrf_controller["writes"]
    assert not VRF_TEXT_FIELDS.keys() & write["data"]["coreData"].keys()
    assert not VRF_TEXT_FIELDS.keys() & vrf_controller["row"]["coreData"].keys()
    for check_mode in (True, False):
        assert _run(strategy, entry, state, check_mode).output.format()["changed"] is False
        assert len(vrf_controller["writes"]) == 1


@pytest.mark.parametrize("vrf_type", AI_TYPES)
@pytest.mark.parametrize("check_mode", [True, False])
@pytest.mark.parametrize(
    "trm,change,error",
    [
        ({}, {"rp_address": "192.0.2.1"}, "trm_enable=True.*rp_address"),
        ({}, {"v6_rp_address": "2001:db8::1"}, "ipv6_trm=True.*v6_rp_address"),
        ({"ipv4Trm": True, "v4RpAbsent": True}, {"rp_address": "192.0.2.1"}, "no_rp=True.*rp_address"),
        ({}, {"netflow_enable": True}, "nf_monitor is required"),
        ({}, {"bgp_passwd_encrypt": "3des"}, "bgp_password is required"),
    ],
)
def test_ai_vrf_rejects_invalid_sparse_dependencies_without_writes(vrf_type, check_mode, trm, change, error, vrf_controller):
    strategy = StandaloneVrfStrategy(fabric_name="FAB", fabric_data={"managementType": vrf_type})
    vrf_controller["row"].update(vrfType=vrf_type, fabricData={"trmData": {"ipv4Trm": False, "ipv6Trm": False, **trm}})
    before = deepcopy(vrf_controller["row"])
    with pytest.raises(ValidationError, match=error):
        _run(strategy, {"vrf_name": "BLUE", **change}, check_mode=check_mode)
    assert vrf_controller["reads"] == 1
    assert not vrf_controller["writes"]
    assert vrf_controller["row"] == before


@pytest.mark.parametrize("vrf_type", AI_TYPES)
@pytest.mark.parametrize("check_mode", [True, False])
@pytest.mark.parametrize(
    "change,feature",
    [
        ({"trm_enable": True, "no_rp": True, "underlay_mcast_ip": "239.1.1.1"}, "IPv4 Tenant Routed Multicast"),
        ({"ipv6_trm": True, "v6_no_rp": True, "underlay_mcast_ip": "239.1.1.1"}, "IPv6 Tenant Routed Multicast"),
        ({"netflow_enable": True, "nf_monitor": "MON"}, "NetFlow"),
    ],
)
def test_ai_vrf_rejects_feature_disabled_on_fabric_before_write(vrf_type, check_mode, change, feature, vrf_controller):
    management = {"type": vrf_type, "tenantRoutedMulticast": False, "tenantRoutedMulticastIpv6": False, "netflowSettings": {"netflow": False}}
    strategy = StandaloneVrfStrategy(fabric_name="FAB", fabric_data={"managementType": vrf_type, "manageFabricDetails": {"management": management}})
    vrf_controller["row"]["vrfType"] = vrf_type
    before = deepcopy(vrf_controller["row"])
    with pytest.raises(NDStateMachineError, match=f"requires {feature} to be enabled in fabric settings"):
        _run(strategy, {"vrf_name": "BLUE", **change}, check_mode=check_mode, check_fabric_features=True)
    assert vrf_controller["reads"] == 1
    assert not vrf_controller["writes"]
    assert vrf_controller["row"] == before


@pytest.mark.parametrize("vrf_type", AI_TYPES)
def test_ai_vrf_rejects_invalid_merged_definition_on_create(vrf_type, vrf_controller):
    strategy = StandaloneVrfStrategy(fabric_name="FAB", fabric_data={"managementType": vrf_type})
    vrf_controller["row"] = None
    with pytest.raises(ValidationError, match="nf_monitor is required"):
        _run(strategy, {"vrf_name": "BLUE", "netflow_enable": True})
    assert not vrf_controller["writes"]


@pytest.mark.parametrize("vrf_type", AI_TYPES)
def test_ai_sparse_vrf_update_uses_saved_dependencies_and_skips_unrelated_legacy_errors(vrf_type, vrf_controller):
    strategy = StandaloneVrfStrategy(fabric_name="FAB", fabric_data={"managementType": vrf_type})
    trm = {
        "ipv4Trm": True,
        "v4RpExternal": True,
        "v4RpAddress": "192.0.2.1",
        "ipv6Trm": True,
        "v6RpAbsent": True,
        "v6RpAddress": "2001:db8::1",
        "mvpnRouteTargetImport": ["65000:1"],
    }
    vrf_controller["row"].update(vrfType=vrf_type, fabricData={"trmData": deepcopy(trm), "netflow": True, "bgpPasswordKeyType": "3des"})
    entry = {"vrf_name": "BLUE", "rp_address": "192.0.2.2", "bgp_log_neighbor_change": True}
    assert _run(strategy, entry, check_mode=True).output.format()["changed"] is True
    assert not vrf_controller["writes"]
    assert _run(strategy, entry).output.format()["changed"] is True
    (write,) = vrf_controller["writes"]
    sent = write["data"]["fabricData"]
    assert sent["trmData"] == {**trm, "v4RpAddress": "192.0.2.2"}
    assert sent["netflow"] is True and "netflowMonitor" not in sent
    assert sent["bgpPasswordKeyType"] == "3des"
    assert _run(strategy, entry).output.format()["changed"] is False
    assert len(vrf_controller["writes"]) == 1
    assert _run(strategy, {"vrf_name": "BLUE", "netflow_enable": False}).output.format()["changed"] is True
    assert vrf_controller["writes"][-1]["data"]["fabricData"]["netflow"] is False


@pytest.mark.parametrize("state", ["replaced", "overridden", "staged"])
def test_parent_retained_text_is_not_hidden_by_comparison(state, vrf_controller):
    strategy = MultisiteParentVrfStrategy(fabric_name="FAB", fabric_data={"managementType": "vxlan"})
    text_fields = {"vrfVlanName", "vrfInterfaceDescription", "vrfDescription"}
    before = {key: vrf_controller["row"]["coreData"][key] for key in text_fields}
    sm = _run(strategy, {"vrf_name": "BLUE"}, state)
    assert len(sm.sent) == 1
    assert not text_fields.intersection(vrf_controller["writes"][0]["data"].get("coreData", {}))
    assert {key: vrf_controller["row"]["coreData"][key] for key in text_fields} == before
    assert len(_run(strategy, {"vrf_name": "BLUE"}, state, check_mode=True).sent) == 1
    assert len(vrf_controller["writes"]) == 1


@pytest.mark.parametrize("vrf_type", ["vxlanIbgp", "vxlanEbgp", "vxlanCampus"])
@pytest.mark.parametrize("change", [{"no_rp": True}, {"trm_enable": False}])
def test_child_trm_transition_prunes_only_inherited_fields(vrf_type, change, vrf_controller):
    strategy = ChildVrfStrategy(fabric_name="FAB", fabric_data={"management": {"type": vrf_type}})
    vrf_controller["row"]["vrfType"] = vrf_type
    vrf_controller["row"]["fabricData"] = {
        "trmData": {
            "ipv4Trm": True,
            "v4RpAbsent": False,
            "v4RpExternal": False,
            "v4RpAddress": "192.0.2.1",
            "loopbackNumber": 17,
            "l3VniMulticastGroup": "239.1.1.1",
        }
    }
    before = deepcopy(vrf_controller["row"])
    for index, check_mode in enumerate((True, False, False, True)):
        sm = _run(strategy, {"vrf_name": "BLUE", **change}, check_mode=check_mode)
        assert bool(len(sm.sent)) is (index < 2)
        assert vrf_controller["reads"] == index + 1
        assert len(vrf_controller["writes"]) == (0 if index == 0 else 1)
    trm = vrf_controller["writes"][0]["data"]["fabricData"]["trmData"]
    assert "v4RpAddress" not in trm
    assert not trm.get("v4RpExternal")
    assert ("l3VniMulticastGroup" in trm) is ("no_rp" in change)
    assert vrf_controller["row"]["coreData"] == before["coreData"]


@pytest.mark.parametrize("vrf_type", ["vxlanIbgp", "vxlanEbgp", "vxlanCampus"])
@pytest.mark.parametrize("change", [{"no_rp": True, "rp_address": "192.0.2.2"}, {"trm_enable": False, "rp_address": "192.0.2.2"}])
def test_child_trm_transition_rejects_explicit_contradictions(vrf_type, change, vrf_controller):
    strategy = ChildVrfStrategy(fabric_name="FAB", fabric_data={"management": {"type": vrf_type}})
    vrf_controller["row"]["vrfType"] = vrf_type
    vrf_controller["row"]["fabricData"] = {"trmData": {"ipv4Trm": True, "v4RpAddress": "192.0.2.1", "loopbackNumber": 17, "l3VniMulticastGroup": "239.1.1.1"}}
    before = deepcopy(vrf_controller["row"])
    with pytest.raises((AssertionError, ValidationError), match="(RP settings|rp_address)"):
        _run(strategy, {"vrf_name": "BLUE", **change})
    assert not vrf_controller["writes"]
    assert vrf_controller["row"] == before


@pytest.mark.parametrize("strategy_cls", [StandaloneVrfStrategy, ChildVrfStrategy])
@pytest.mark.parametrize("vrf_type", ["vxlanIbgp", "vxlanEbgp", "vxlanCampus", "aimlVxlanIbgp", "aimlVxlanEbgp"])
@pytest.mark.parametrize("family", [4, 6])
def test_trm_disable_preserves_other_family_and_common_settings(strategy_cls, vrf_type, family, vrf_controller):
    strategy = strategy_cls(fabric_name="FAB", fabric_data={"managementType": vrf_type})
    vrf_controller["row"]["vrfType"] = vrf_type
    trm = {
        "ipv4Trm": True,
        "ipv6Trm": True,
        "v4RpAddress": "192.0.2.1",
        "v6RpAddress": "2001:db8::1",
        "loopbackNumber": 17,
        "l3VniMulticastGroup": "239.1.1.1",
        "mvpnRouteTargetImport": ["65000:1"],
    }
    vrf_controller["row"]["fabricData"] = {"trmData": trm}
    field = "trm_enable" if family == 4 else "ipv6_trm"
    for index, check_mode in enumerate((True, False, False, True)):
        sm = _run(strategy, {"vrf_name": "BLUE", field: False}, check_mode=check_mode)
        assert bool(len(sm.sent)) is (index < 2)
        assert vrf_controller["reads"] == index + 1
        assert len(vrf_controller["writes"]) == (0 if index == 0 else 1)
    updated = vrf_controller["row"]["fabricData"]["trmData"]
    assert f"v{family}RpAddress" not in updated
    assert updated[f"v{10 - family}RpAddress"] == trm[f"v{10 - family}RpAddress"]
    for shared in ("loopbackNumber", "l3VniMulticastGroup", "mvpnRouteTargetImport"):
        assert updated[shared] == trm[shared]


@pytest.mark.parametrize("vrf_type", ["vxlanIbgp", "aimlVxlanIbgp", "aimlVxlanEbgp"])
@pytest.mark.parametrize("family", [4, 6])
@pytest.mark.parametrize("enabled", [False, True])
def test_sparse_trm_disable_clears_last_family_and_common_fields(vrf_type, family, enabled, vrf_controller):
    strategy = StandaloneVrfStrategy(fabric_name="FAB", fabric_data={"managementType": vrf_type})
    vrf_controller["row"]["vrfType"] = vrf_type
    stale = {
        f"v{family}RpAddress": "192.0.2.1" if family == 4 else "2001:db8::1",
        f"v{family}RpExternal": True,
        f"v{family}MulticastGroup": "239.1.2.0/24" if family == 4 else "ff3e::/96",
        "loopbackNumber": 17,
        "l3VniMulticastGroup": "239.1.1.1",
        "mvpnRouteTargetImport": ["65000:1"],
        "mvpnRouteTargetExport": ["65000:2"],
    }
    flag, field = ("ipv4Trm", "trm_enable") if family == 4 else ("ipv6Trm", "ipv6_trm")
    vrf_controller["row"]["fabricData"] = {"trmData": {"ipv4Trm": False, "ipv6Trm": False, **stale, flag: enabled}}
    entry = {"vrf_name": "BLUE", field: False}
    assert _run(strategy, entry, check_mode=True).output.format()["changed"] is True
    assert not vrf_controller["writes"]
    assert _run(strategy, entry).output.format()["changed"] is True
    (write,) = vrf_controller["writes"]
    for fabric_data in (write["data"]["fabricData"], vrf_controller["row"]["fabricData"]):
        trm = fabric_data["trmData"]
        assert trm[flag] is False
        assert not (stale.keys() - {f"v{family}RpExternal"}).intersection(trm)
        assert not trm.get(f"v{family}RpExternal")
    assert _run(strategy, entry).output.format()["changed"] is False
    assert len(vrf_controller["writes"]) == 1


@pytest.mark.parametrize("vrf_type", ["vxlanIbgp", "vxlanEbgp", "aimlVxlanIbgp", "aimlVxlanEbgp"])
@pytest.mark.parametrize("state", ["staged", "replaced", "overridden"])
@pytest.mark.parametrize("family", [4, 6])
def test_trm_sparse_disable_does_not_cause_authoritative_update(vrf_type, state, family, vrf_controller):
    strategy = StandaloneVrfStrategy(fabric_name="FAB", fabric_data={"managementType": vrf_type})
    flag, enabled = ("ipv4Trm", "trm_enable") if family == 4 else ("ipv6Trm", "ipv6_trm")
    prefix = "" if family == 4 else "v6_"
    external = f"v{family}RpExternal"
    vrf_controller.update(row=None, omit_unsent_rp_external=external)
    entry = {"vrf_name": "BLUE", "vrf_id": 50000, "vlan_id": 2001, "l3vni_wo_vlan": False}
    address = "192.0.2.1" if family == 4 else "2001:db8::1"
    seed = {**entry, enabled: True, f"{prefix}rp_external": True, f"{prefix}rp_address": address, "underlay_mcast_ip": "239.1.1.1"}
    assert _run(strategy, seed, "staged").output.format()["changed"] is True
    assert vrf_controller["row"]["fabricData"]["trmData"][external] is True

    assert _run(strategy, {"vrf_name": "BLUE", enabled: False}).output.format()["changed"] is True
    _seed_write, merged_write = vrf_controller["writes"]
    disabled = deepcopy(vrf_controller["row"])
    for row in (merged_write["data"], disabled):
        trm = row["fabricData"]["trmData"]
        assert trm[flag] is False
        assert external not in trm

    for check_mode in (True, False):
        assert _run(strategy, {**entry, enabled: False}, state, check_mode=check_mode).output.format()["changed"] is False
        assert len(vrf_controller["writes"]) == 2
        assert vrf_controller["row"] == disabled

    real_change = {**entry, enabled: False, "bgp_log_neighbor_change": True}
    assert _run(strategy, real_change, state).output.format()["changed"] is True
    assert len(vrf_controller["writes"]) == 3
    fabric_data = vrf_controller["writes"][-1]["data"]["fabricData"]
    assert fabric_data["bgpLogNeighborChange"] is True
    assert fabric_data["trmData"][external] is False


@pytest.mark.parametrize("vrf_type", ["vxlanEbgp", "aimlVxlanEbgp"])
@pytest.mark.parametrize("family", [4, 6])
@pytest.mark.parametrize(
    "saved_trm,proposed_trm,sparse,same",
    [
        ({"ipv6Trm": False}, {"ipv6Trm": False, "v6RpExternal": False}, False, True),
        ({"ipv6Trm": False, "v6RpExternal": False}, {"ipv6Trm": False}, False, True),
        ({"ipv6Trm": False}, {"ipv6Trm": False, "v6RpExternal": False}, True, False),
        ({"ipv6Trm": False, "v6RpExternal": True}, {"ipv6Trm": False, "v6RpExternal": False}, False, False),
        ({"ipv6Trm": False, "v6RpExternal": True}, {"ipv6Trm": False}, False, False),
        ({"ipv6Trm": False}, {"ipv6Trm": False, "v6RpExternal": True}, False, False),
        ({"ipv6Trm": True}, {"ipv6Trm": True, "v6RpExternal": False}, False, False),
        ({"ipv6Trm": True}, {"ipv6Trm": False, "v6RpExternal": False}, False, False),
        ({}, {"v6RpExternal": False}, False, False),
        ({}, {"ipv6Trm": False, "v6RpExternal": False}, False, False),
        ({"ipv6Trm": False}, {"v6RpExternal": False}, False, False),
        ({"ipv6Trm": False, "v6RpExternal": None}, {"ipv6Trm": False, "v6RpExternal": False}, False, False),
    ],
)
def test_trm_external_rp_equivalence_is_limited_to_full_disabled_comparison(vrf_type, family, saved_trm, proposed_trm, sparse, same):
    identity = {"fabricName": "FAB", "vrfName": "BLUE", "vrfType": vrf_type}
    if family == 4:
        keys = {"ipv6Trm": "ipv4Trm", "v6RpExternal": "v4RpExternal"}
        saved_trm = {keys[key]: value for key, value in saved_trm.items()}
        proposed_trm = {keys[key]: value for key, value in proposed_trm.items()}
    saved = VrfDataModel.from_response({**identity, "fabricData": {"trmData": saved_trm}})
    proposed = VrfDataModel.from_config({**identity, "fabricData": {"trmData": proposed_trm}})
    before = saved.to_payload(), proposed.to_payload()
    assert saved.get_diff(proposed, exclude_unset=sparse) is same
    assert (saved.to_payload(), proposed.to_payload()) == before


@pytest.mark.parametrize("strategy_cls", [StandaloneVrfStrategy, ChildVrfStrategy])
@pytest.mark.parametrize("vrf_type", ["vxlanIbgp", "aimlVxlanIbgp", "aimlVxlanEbgp"])
@pytest.mark.parametrize("enabled", [False, True])
def test_sparse_netflow_disable_clears_saved_monitor(strategy_cls, vrf_type, enabled, vrf_controller):
    strategy = strategy_cls(fabric_name="FAB", fabric_data={"managementType": vrf_type})
    vrf_controller["row"]["vrfType"] = vrf_type
    vrf_controller["row"]["fabricData"] = {"netflow": enabled, "netflowMonitor": "MONITOR", "bgpLogNeighborChange": True}
    entry = {"vrf_name": "BLUE", "netflow_enable": False}
    assert _run(strategy, entry, check_mode=True).output.format()["changed"] is True
    assert not vrf_controller["writes"]
    assert _run(strategy, entry).output.format()["changed"] is True
    (write,) = vrf_controller["writes"]
    for fabric_data in (write["data"]["fabricData"], vrf_controller["row"]["fabricData"]):
        assert fabric_data["netflow"] is False
        assert "netflowMonitor" not in fabric_data
        assert fabric_data["bgpLogNeighborChange"] is True
    assert _run(strategy, entry).output.format()["changed"] is False
    assert len(vrf_controller["writes"]) == 1


def test_comparison_does_not_mutate_readback_or_sparse_clear_intent():
    raw = {"fabricName": "FAB", "vrfName": "BLUE", "vrfType": "vxlan", "coreData": {"vrfVlanName": "VLAN"}}
    current = VrfDataModel.from_response(raw)
    sparse = VrfDataModel.from_config({"fabric_name": "FAB", "vrf_name": "BLUE", "vrf_type": "vxlan"})
    clear = VrfDataModel.from_config({**sparse.to_payload(), "coreData": {"vrfVlanName": ""}})
    before = deepcopy(raw)
    assert current.get_diff(sparse, exclude_unset=True)
    assert not current.get_diff(clear, exclude_unset=True)
    assert current.to_payload() == before
    assert sparse.to_payload() == {"fabricName": "FAB", "vrfName": "BLUE", "vrfType": "vxlan"}
    assert clear.to_payload()["coreData"] == {"vrfVlanName": ""}
    assert raw == before


@pytest.mark.parametrize("field,wire", [("import_mvpn_rt", "mvpnRouteTargetImport"), ("export_mvpn_rt", "mvpnRouteTargetExport")])
@pytest.mark.parametrize("vrf_type", ["vxlanIbgp", "vxlanEbgp", "vxlanCampus"])
def test_child_mvpn_explicit_clear_preserves_intent_and_omitted_readback_converges(field, wire, vrf_type, vrf_controller):
    strategy = ChildVrfStrategy(fabric_name="FAB", fabric_data={"managementType": vrf_type})
    vrf_controller["row"]["vrfType"] = vrf_type
    vrf_controller["row"]["fabricData"] = {"trmData": {"ipv4Trm": True, "v4RpAbsent": True, "l3VniMulticastGroup": "239.1.1.1", wire: ["65000:1"]}}
    for index, check_mode in enumerate((True, False, False, True)):
        sm = _run(strategy, {"vrf_name": "BLUE", field: []}, check_mode=check_mode)
        assert bool(len(sm.sent)) is (index < 2)
        assert vrf_controller["reads"] == index + 1
        assert len(vrf_controller["writes"]) == (0 if index == 0 else 1)
        if index == 1:
            assert vrf_controller["writes"][0]["data"]["fabricData"]["trmData"][wire] == []
            vrf_controller["row"]["fabricData"]["trmData"].pop(wire)
