# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Writable attachment state semantics from one existing inventory snapshot."""

from copy import deepcopy
from types import SimpleNamespace

import pytest

from ansible_collections.cisco.nd.plugins.module_utils.models.manage_networks.config_models import NetworkAttachmentOptionsConfigModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.config_models import VrfAttachmentOptionsConfigModel
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.network_attachment_manager import NetworkAttachmentManager
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.vrf_attachment_manager import VrfAttachmentManager


def attachment(kind):
    options = (
        {
            "loopbackId": 700,
            "loopbackIpv4Address": "198.18.1.1",
            "loopbackIpv6Address": "2001:db8::1",
            "routeTargetImport": ["65000:1"],
            "routeTargetExport": ["65000:2"],
            "evpnRouteTargetImport": ["65000:3"],
            "evpnRouteTargetExport": ["65000:4"],
        }
        if kind == "vrf"
        else {"sviEnabled": False, "switchRouteTargetImport": ["65000:1"], "switchRouteTargetExport": ["65000:2"]}
    )
    row = {
        kind + "Name": "BLUE",
        "switchId": "SW1",
        "vlanId": 2001,
        "attach": True,
        "instanceValues": options,
        "extraConfig": "! retained",
        "status": "inSync",
        "switchName": "leaf1",
    }
    if kind == "network":
        row["interfaces"] = [{"mode": "trunk", "interfaceRange": "Ethernet1/4"}]
    return row


def plan(kind, current, desired, state="merged"):
    if kind == "network":
        return NetworkAttachmentManager.planned_attach_payloads(current, desired, state=state)
    coordinator = SimpleNamespace(_attachment_matches=VrfAttachmentManager.attachment_matches)
    return VrfAttachmentManager(coordinator).planned_attach_payloads(current, desired, state=state)


@pytest.mark.parametrize("kind", ["vrf", "network"])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_ip_only_attachment_obeys_state_and_preserves_identity_without_mutating_inputs(kind, state):
    saved = attachment(kind)
    desired = {kind + "Name": "BLUE", "switchId": "SW1", "attach": True}
    before = deepcopy((saved, desired))
    payloads = plan(kind, {("BLUE", "SW1"): saved}, {("BLUE", "SW1"): desired}, state)
    assert (saved, desired) == before
    if state == "merged":
        assert payloads == []
    else:
        payload = payloads[0]
        assert payload["vlanId"] == 2001
        assert payload["extraConfig"] == ""
        assert payload["instanceValues"] == {}
        if kind == "network":
            assert payload["interfaces"] == []
        assert "status" not in payload and "switchName" not in payload


@pytest.mark.parametrize("kind,key", [("vrf", "routeTargetImport"), ("network", "switchRouteTargetImport")])
@pytest.mark.parametrize("value", [["65000:9"], []])
def test_merged_changed_or_cleared_target_retains_every_omitted_sibling(kind, key, value):
    saved = attachment(kind)
    desired = {kind + "Name": "BLUE", "switchId": "SW1", "attach": True, "instanceValues": {key: value}}
    payload = plan(kind, {("BLUE", "SW1"): saved}, {("BLUE", "SW1"): desired})[0]
    assert payload["instanceValues"] == {**saved["instanceValues"], key: value}
    assert payload["extraConfig"] == saved["extraConfig"]
    if kind == "network":
        assert payload["interfaces"] == saved["interfaces"]
    readback = deepcopy(payload)
    if not value:
        readback["instanceValues"].pop(key)
    assert plan(kind, {("BLUE", "SW1"): readback}, {("BLUE", "SW1"): desired}) == []


@pytest.mark.parametrize("kind", ["vrf", "network"])
def test_freeform_only_preserves_omitted_options_in_merged(kind):
    saved = attachment(kind)
    desired = {kind + "Name": "BLUE", "switchId": "SW1", "attach": True, "extraConfig": "! new"}
    payload = plan(kind, {("BLUE", "SW1"): saved}, {("BLUE", "SW1"): desired})[0]
    assert payload["instanceValues"] == saved["instanceValues"]
    assert payload["extraConfig"] == "! new"


@pytest.mark.parametrize("options", [{"loopbackId": 0}, {"loopbackIpv4Address": "198.18.1.2"}, {"loopbackIpv6Address": "2001:db8::2"}])
def test_merged_loopback_updates_include_existing_dependent_tuple(options):
    saved = attachment("vrf")
    desired = {"vrfName": "BLUE", "switchId": "SW1", "attach": True, "instanceValues": options}
    payload = plan("vrf", {("BLUE", "SW1"): saved}, {("BLUE", "SW1"): desired})[0]
    assert payload["instanceValues"] == {**saved["instanceValues"], **options}


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
@pytest.mark.parametrize("options", [{"loopbackId": 0}, {"loopbackIpv4Address": "198.18.1.2"}])
def test_incomplete_new_or_authoritative_loopback_is_rejected_before_request(state, options):
    desired = {"vrfName": "BLUE", "switchId": "SW1", "attach": True, "instanceValues": options}
    with pytest.raises(ValueError, match="requires loopback_id and at least one loopback address"):
        plan("vrf", {}, {("BLUE", "SW1"): desired}, state)


@pytest.mark.parametrize("state", ["replaced", "overridden", "staged"])
@pytest.mark.parametrize("options", [{"loopbackId": 0}, {"loopbackIpv4Address": "198.18.1.2"}])
def test_authoritative_loopback_does_not_inherit_an_omitted_companion(state, options):
    desired = {"vrfName": "BLUE", "switchId": "SW1", "attach": True, "instanceValues": options}
    with pytest.raises(ValueError, match="requires loopback_id and at least one loopback address"):
        plan("vrf", {("BLUE", "SW1"): attachment("vrf")}, {("BLUE", "SW1"): desired}, state)


def test_unchanged_svi_only_is_noop_and_false_is_not_treated_as_omitted():
    saved = attachment("network")
    desired = {"networkName": "BLUE", "switchId": "SW1", "attach": True, "instanceValues": {"sviEnabled": False}}
    assert plan("network", {("BLUE", "SW1"): saved}, {("BLUE", "SW1"): desired}) == []
    desired["instanceValues"]["sviEnabled"] = True
    assert plan("network", {("BLUE", "SW1"): saved}, {("BLUE", "SW1"): desired})[0]["instanceValues"]["sviEnabled"] is True


@pytest.mark.parametrize("kind", ["vrf", "network"])
def test_explicit_empty_options_reset_managed_options_but_preserve_omitted_freeform(kind):
    saved = attachment(kind)
    desired = {kind + "Name": "BLUE", "switchId": "SW1", "attach": True, "instanceValues": {}}
    payload = plan(kind, {("BLUE", "SW1"): saved}, {("BLUE", "SW1"): desired})[0]
    assert payload["instanceValues"] == {}
    assert payload["extraConfig"] == saved["extraConfig"]
    assert plan(kind, {("BLUE", "SW1"): payload}, {("BLUE", "SW1"): desired}) == []


def test_authoritative_missing_ports_detach_only_the_explicitly_targeted_switch():
    saved = attachment("network")
    current = {("BLUE", "SW1"): saved, ("BLUE", "SW2"): {**saved, "switchId": "SW2"}}
    desired = {
        ("BLUE", "SW1"): {"networkName": "BLUE", "switchId": "SW1", "attach": True},
        ("BLUE", "SW2"): {"networkName": "BLUE", "switchId": "SW2", "attach": True, "interfaces": []},
    }
    payloads = NetworkAttachmentManager.planned_detach_payloads("replaced", [{"network_name": "BLUE"}], current, desired, {("BLUE", "SW1")})
    assert [payload["switchId"] for payload in payloads] == ["SW1"]


@pytest.mark.parametrize("kind", ["vrf", "network"])
def test_reset_scope_covers_every_public_attachment_option(kind):
    options = {"dpu_secure": True, "dpu_affinity": "dynamic"}
    if kind == "vrf":
        options.update(
            loopback_id=0,
            loopback_ipv4_address="198.18.1.1",
            loopback_ipv6_address="2001:db8::1",
            import_vpn_rt=["65000:1"],
            export_vpn_rt=["65000:2"],
            import_evpn_rt=["65000:3"],
            export_evpn_rt=["65000:4"],
        )
        manager = VrfAttachmentManager
        config_model = VrfAttachmentOptionsConfigModel
    else:
        options.update(svi_enabled=False, switch_route_target_import=["65000:1"], switch_route_target_export=["65000:2"], is_active=True)
        manager = NetworkAttachmentManager
        config_model = NetworkAttachmentOptionsConfigModel
    assert set(options) == set(config_model.model_fields)
    mapped = manager.attachment_instance_values({"attachment_options": options})
    assert set(mapped) == manager.managed_instance_fields


def test_passive_vpc_peer_retains_its_existing_ports_when_source_attachment_changes():
    saved = attachment("network")
    peer = {**saved, "switchId": "SW2", "interfaces": [{"mode": "trunk", "interfaceRange": "Ethernet1/9"}]}
    desired = {("BLUE", "SW1"): {"networkName": "BLUE", "switchId": "SW1", "attach": True, "interfaces": []}}
    expanded = NetworkAttachmentManager.expand_desired_attachments_with_vpc_peers(desired, [{**saved, "peerSwitchId": "SW2"}, peer])
    assert expanded[("BLUE", "SW2")]["interfaces"] == peer["interfaces"]
    assert peer["interfaces"] == [{"mode": "trunk", "interfaceRange": "Ethernet1/9"}]


@pytest.mark.parametrize("kind,key,default", [("network", "sviEnabled", True), ("network", "dpuSecure", False), ("vrf", "dpuSecure", False)])
def test_unreported_schema_default_does_not_create_a_false_attachment_change(kind, key, default):
    current = {kind + "Name": "BLUE", "switchId": "SW1", "attach": True, "instanceValues": {}}
    desired = {**current, "instanceValues": {key: default}}
    assert plan(kind, {("BLUE", "SW1"): current}, {("BLUE", "SW1"): desired}) == []
    desired["instanceValues"][key] = not default
    assert plan(kind, {("BLUE", "SW1"): current}, {("BLUE", "SW1"): desired})


def test_layer2_attachment_does_not_inject_an_inapplicable_svi_default():
    current = {"networkName": "BLUE", "switchId": "SW1", "attach": True, "instanceValues": {}, "extraConfig": "! saved"}
    desired = {"networkName": "BLUE", "switchId": "SW1", "attach": True}
    payload = plan("network", {("BLUE", "SW1"): current}, {("BLUE", "SW1"): desired}, "replaced")[0]
    assert "instanceValues" not in payload
    assert payload["extraConfig"] == ""


def test_network_option_reset_rejects_unrecognized_saved_fields_before_writes():
    current = attachment("network")
    current["instanceValues"]["unsupportedOption"] = "preserve"
    desired = {"networkName": "BLUE", "switchId": "SW1", "attach": True, "instanceValues": {}}
    with pytest.raises(ValueError, match="unrecognized saved fields: unsupportedOption"):
        plan("network", {("BLUE", "SW1"): current}, {("BLUE", "SW1"): desired})


class _NetworkOptionMergeController:
    """Record attachment requests and model vPC port and full option clears."""

    def __init__(self, saved, scope, check=False, reject=False, version="4.3.1.175"):
        self.saved = deepcopy(saved)
        self.calls = []
        self.reject = reject
        self.strategy = SimpleNamespace(is_parent=scope != "standalone", is_multicluster=scope == "mcfg")
        self.orchestrator = SimpleNamespace(
            _make_endpoint=lambda cls: cls(fabric_name="FAB"), _request=self.request, rest_send=SimpleNamespace(controller_version=version)
        )
        self.manager = NetworkAttachmentManager(
            SimpleNamespace(
                module=SimpleNamespace(check_mode=check),
                _new_network_orchestrator=lambda *_args: (self.orchestrator, None),
                _finalize_api_trace=lambda _results, targets: {"changed": True, "deploy_targets": targets},
            )
        )

    def request(self, **request):
        self.calls.append(deepcopy(request))
        rows = request["data"]["attachments"]
        if request["operation_type"].is_read_only():
            return {"results": [{"status": "success"} for row in rows]}
        if self.reject:
            return {"results": [{"status": "failed", "message": "controller rejection"}]}
        for row in rows:
            current = self.saved[(row["networkName"], row["switchId"])]
            if row["attach"] is False and current.get("peerSwitchId"):
                peer = self.saved[(row["networkName"], current["peerSwitchId"])]
                current.update(attach=False, interfaces=[])
                peer.update(attach=False, interfaces=[])
            values = row.get("instanceValues")
            if values == {}:
                current["instanceValues"] = {}
            elif values is not None:
                current.setdefault("instanceValues", {}).update({key: value for key, value in values.items() if value not in (None, "", [], {})})
            current.update({key: value for key, value in row.items() if key != "instanceValues"})
        return {"results": [{"status": "success"} for row in rows]}

    def readback(self):
        observed = deepcopy(self.saved)
        for row in observed.values():
            if row.get("instanceValues", {}).get("sviEnabled") is True:
                row["instanceValues"].pop("sviEnabled")
        return observed


def _vpc_attachments():
    return {
        ("BLUE", switch): {
            "networkName": "BLUE",
            "switchId": switch,
            "peerSwitchId": peer,
            "vlanId": 2450,
            "attach": True,
            "interfaces": [{"mode": "trunk", "interfaceRange": port, "nativeVlan": native}],
        }
        for switch, peer, port, native in [("A", "B", "Ethernet1/1", False), ("B", "A", "Ethernet1/9", True)]
    }


def _apply_vpc_phases(controller, state, desired, observed):
    manager = controller.manager
    args = {"state": state, "config": [{"network_name": "BLUE", "deploy": False}]}
    details = list(observed.values())
    pre = manager.apply_phase(args, controller.strategy, "pre", desired, ["BLUE"], observed, details)
    current = manager.attachment_map_after_detach(observed, pre.get("payloads", []))
    post = manager.apply_phase(args, controller.strategy, "post", pre.get("desired", desired), ["BLUE"], current, details)
    return pre, post


@pytest.mark.parametrize("state", ["replaced", "overridden", "staged"])
@pytest.mark.parametrize("scope", ["standalone", "msd", "mcfg"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("intent", ["omitted", "empty", "peer_explicit"])
@pytest.mark.parametrize("missing_direction", [None, "A", "B"])
def test_vpc_authoritative_port_clear_updates_only_explicit_attachments_without_detaching(state, scope, check_mode, intent, missing_direction):
    current = _vpc_attachments()
    if missing_direction:
        current[("BLUE", missing_direction)].pop("peerSwitchId")
    source = {"networkName": "BLUE", "switchId": "A", "attach": True}
    if intent == "empty":
        source["interfaces"] = []
    desired = {("BLUE", "A"): source}
    expected_targets = ["A"]
    if intent == "peer_explicit":
        desired[("BLUE", "B")] = {**source, "switchId": "B"}
        expected_targets.append("B")

    controller = _NetworkOptionMergeController(current, scope, check=check_mode)
    pre, post = _apply_vpc_phases(controller, state, desired, current)
    assert not pre.get("payloads")
    assert not pre.get("deploy_targets")
    assert [row["switchId"] for row in post["payloads"]] == expected_targets
    assert all(row["attach"] is True and row["interfaces"] == [] and row["vlanId"] == 2450 for row in post["payloads"])
    assert post["deploy_targets"] == {}
    if check_mode:
        assert controller.calls == []
        assert controller.readback() == current
    else:
        (call,) = controller.calls
        assert [row["switchId"] for row in call["data"]["attachments"]] == expected_targets
        assert all(row["attach"] is True and row["interfaces"] == [] for row in call["data"]["attachments"])
        observed = controller.readback()
        assert all(row["attach"] is True for row in observed.values())
        assert observed[("BLUE", "A")]["interfaces"] == []
        assert observed[("BLUE", "B")]["interfaces"] == ([] if intent == "peer_explicit" else current[("BLUE", "B")]["interfaces"])
        controller.calls.clear()
        pre, post = _apply_vpc_phases(controller, state, desired, observed)
        assert not pre.get("payloads") and not post.get("payloads") and not controller.calls


@pytest.mark.parametrize("state", ["replaced", "overridden", "staged"])
@pytest.mark.parametrize("scope", ["standalone", "msd", "mcfg"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("explicit_vlan", [False, True])
def test_vpc_partial_port_removal_restores_both_members(state, scope, check_mode, explicit_vlan):
    current = _vpc_attachments()
    current[("BLUE", "A")]["interfaces"].append({"mode": "trunk", "interfaceRange": "Ethernet1/2", "nativeVlan": False})
    peer = current[("BLUE", "B")]
    peer["vlanId"] = 2451
    peer["instanceValues"] = {"sviEnabled": False}
    peer["extraConfig"] = "! peer config"
    retained_ports = current[("BLUE", "A")]["interfaces"][:1]
    desired = {
        ("BLUE", "A"): {
            "networkName": "BLUE",
            "switchId": "A",
            "attach": True,
            "interfaces": retained_ports,
            "instanceValues": {"sviEnabled": True},
            "extraConfig": "! source config",
        },
    }
    if explicit_vlan:
        desired[("BLUE", "A")]["vlanId"] = current[("BLUE", "A")]["vlanId"]
    controller = _NetworkOptionMergeController(current, scope, check=check_mode)

    pre, post = _apply_vpc_phases(controller, state, desired, current)

    assert pre["deploy_targets"] == {"BLUE": {"A", "B"}}
    if check_mode:
        assert controller.calls == []
        assert controller.readback() == current
        detach = pre["check_mode_attachment_payloads"]
        reattach = post["check_mode_attachment_payloads"]
    else:
        detach, reattach = (call["data"]["attachments"] for call in controller.calls if not call["operation_type"].is_read_only())
    assert len(detach) == 1 and detach[0]["switchId"] == "A" and detach[0]["attach"] is False
    targets = {row["switchId"]: row for row in reattach}
    assert set(targets) == {"A", "B"} and all(row["attach"] for row in targets.values())
    assert targets["A"]["interfaces"] == retained_ports
    assert targets["A"]["vlanId"] == current[("BLUE", "A")]["vlanId"]
    for field in ("interfaces", "vlanId", "instanceValues", "extraConfig"):
        assert targets["B"][field] == peer[field]

    if not check_mode:
        observed = controller.readback()
        assert observed[("BLUE", "B")] == peer
        assert observed[("BLUE", "A")]["attach"] is True
        assert observed[("BLUE", "A")]["interfaces"] == retained_ports
        controller.calls.clear()
        pre, post = _apply_vpc_phases(controller, state, desired, observed)
        assert not pre.get("payloads") and not post.get("payloads") and not controller.calls


@pytest.mark.parametrize("missing", ["peer_row", "saved_interfaces"])
@pytest.mark.parametrize("check_mode", [False, True])
def test_vpc_partial_port_removal_fails_before_detach_if_peer_cannot_be_restored(missing, check_mode):
    current = _vpc_attachments()
    current[("BLUE", "A")]["interfaces"].append({"mode": "trunk", "interfaceRange": "Ethernet1/2"})
    if missing == "peer_row":
        current.pop(("BLUE", "B"))
    else:
        current[("BLUE", "B")].pop("interfaces")
    desired = {("BLUE", "A"): {"networkName": "BLUE", "switchId": "A", "attach": True, "interfaces": current[("BLUE", "A")]["interfaces"][:1]}}
    controller = _NetworkOptionMergeController(current, "standalone", check=check_mode)

    with pytest.raises(ValueError, match="Cannot safely detach Network 'BLUE': .*inferred vPC peer 'B'"):
        _apply_vpc_phases(controller, "replaced", desired, current)
    assert not controller.calls


def test_vpc_detach_cache_invalidation_preserves_other_networks_on_the_same_members():
    current = _vpc_attachments()
    current[("OTHER", "B")] = {**current[("BLUE", "B")], "networkName": "OTHER"}
    payload = {"networkName": "BLUE", "switchId": "A", "attach": False}
    assert NetworkAttachmentManager.attachment_map_after_detach(current, [payload]) == {("OTHER", "B"): current[("OTHER", "B")]}


@pytest.mark.parametrize("state", ["replaced", "overridden", "staged", "deleted"])
def test_vpc_attachment_removal_still_plans_a_full_detach(state):
    current = _vpc_attachments()
    payloads = NetworkAttachmentManager.planned_detach_payloads(state, [{"network_name": "BLUE"}], current, {})
    assert payloads == [{"networkName": "BLUE", "switchId": switch, "vlanId": 2450, "attach": False} for switch in ("A", "B")]


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("scope", ["standalone", "msd", "mcfg"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("saved_peer_vlan", [2451, None])
def test_reapplying_vpc_attachment_vlan_does_not_write_to_inferred_peer(state, scope, check_mode, saved_peer_vlan):
    current = _vpc_attachments()
    source, peer = current[("BLUE", "A")], current[("BLUE", "B")]
    peer.pop("vlanId")
    if saved_peer_vlan is not None:
        peer["vlanId"] = saved_peer_vlan
    desired = {("BLUE", "A"): {key: value for key, value in source.items() if key != "peerSwitchId"}}
    controller = _NetworkOptionMergeController(current, scope, check=check_mode)

    pre, post = _apply_vpc_phases(controller, state, desired, current)

    assert not pre.get("payloads") and not post.get("payloads")
    assert controller.calls == []
    assert controller.readback() == current


def test_matching_explicit_vpc_attachment_vlans_remain_authoritative():
    current = _vpc_attachments()
    desired = {key: {field: value for field, value in row.items() if field != "peerSwitchId"} for key, row in current.items()}
    for row in desired.values():
        row["vlanId"] = 2451
    controller = _NetworkOptionMergeController(current, "standalone")

    pre, post = _apply_vpc_phases(controller, "replaced", desired, current)

    assert not pre.get("payloads")
    assert post["payloads"] == list(desired.values())
    assert {row["vlanId"] for row in controller.readback().values()} == {2451}


@pytest.mark.parametrize("scope", ["standalone", "msd", "mcfg"])
@pytest.mark.parametrize("version", ["4.2.1.10", "4.3.1.175"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("explicit_options", [False, True])
def test_vpc_network_settings_update_does_not_write_to_inferred_peer(scope, version, check_mode, state, explicit_options):
    current = _vpc_attachments()
    source, peer = current[("BLUE", "A")], current[("BLUE", "B")]
    source.update(instanceValues={"switchRouteTargetImport": ["65000:2"]}, extraConfig="! source config")
    peer.update(instanceValues={"switchRouteTargetImport": ["65000:1"], "sviEnabled": False}, extraConfig="! peer config")
    intent = {"networkName": "BLUE", "switchId": "A", "attach": True, "interfaces": source["interfaces"]}
    if explicit_options:
        intent.update(instanceValues={"switchRouteTargetImport": ["65000:9"]}, extraConfig="! new source config")
    desired = {("BLUE", "A"): intent}
    controller = _NetworkOptionMergeController(current, scope, check=check_mode, version=version)
    pre, post = _apply_vpc_phases(controller, state, desired, current)
    assert not pre.get("payloads")
    if state == "merged" and not explicit_options:
        assert not post.get("payloads") and controller.calls == []
        return
    assert post["deploy_targets"] == {}
    if check_mode:
        assert controller.calls == []
        batch = post["check_mode_attachment_payloads"]
    else:
        (batch,) = [call["data"]["attachments"] for call in controller.calls if not call["operation_type"].is_read_only()]
    (update,) = batch
    assert update["switchId"] == "A" and update["interfaces"] == source["interfaces"]
    assert update["instanceValues"] == intent.get("instanceValues", {})
    assert update["extraConfig"] == intent.get("extraConfig", "")
    observed = controller.readback()
    assert observed[("BLUE", "B")] == peer
    if not check_mode:
        controller.calls.clear()
        pre, post = _apply_vpc_phases(controller, state, desired, observed)
        assert not pre.get("payloads") and not post.get("payloads") and not controller.calls


@pytest.mark.parametrize("kind,option", [("network", "switchRouteTargetImport"), ("vrf", "routeTargetImport")])
@pytest.mark.parametrize("peer_explicit", [False, True])
@pytest.mark.parametrize("peer_has_options", [False, True])
def test_vpc_replacement_resets_only_explicit_members(kind, option, peer_explicit, peer_has_options):
    source = {**attachment(kind), "peerSwitchId": "SW2"}
    peer = {**source, "switchId": "SW2", "peerSwitchId": "SW1", "instanceValues": {option: ["65000:99"]}, "extraConfig": "! peer config"}
    if not peer_has_options:
        peer.pop("instanceValues")
        peer.pop("extraConfig")
    desired = {("BLUE", "SW1"): {kind + "Name": "BLUE", "switchId": "SW1", "attach": True, "instanceValues": {option: ["65000:9"]}}}
    if kind == "network":
        desired[("BLUE", "SW1")]["interfaces"] = source["interfaces"]
        manager = NetworkAttachmentManager
    else:
        manager = VrfAttachmentManager
    if peer_explicit:
        desired[("BLUE", "SW2")] = {kind + "Name": "BLUE", "switchId": "SW2", "attach": True}
        if kind == "network":
            desired[("BLUE", "SW2")]["interfaces"] = peer["interfaces"]
    current = {("BLUE", "SW1"): source, ("BLUE", "SW2"): peer}
    expanded = manager.expand_desired_attachments_with_vpc_peers(desired, current.values())
    payloads = plan(kind, current, expanded, "replaced")
    updates = {row["switchId"]: row for row in payloads}
    assert updates["SW1"]["instanceValues"][option] == ["65000:9"]
    assert updates["SW1"]["extraConfig"] == ""
    if peer_explicit and peer_has_options:
        assert updates["SW2"]["instanceValues"] == {}
        assert updates["SW2"]["extraConfig"] == ""
    else:
        assert set(updates) == {"SW1"}
    for row in payloads:
        current[("BLUE", row["switchId"])] = {**current[("BLUE", row["switchId"])], **row}
    expanded = manager.expand_desired_attachments_with_vpc_peers(desired, current.values())
    assert plan(kind, current, expanded, "replaced") == []


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
def test_vpc_vrf_vlan_transition_carries_each_members_own_settings(state):
    source = {**attachment("vrf"), "peerSwitchId": "SW2"}
    peer = {**source, "switchId": "SW2", "peerSwitchId": "SW1", "instanceValues": {"routeTargetImport": ["65000:9"]}, "extraConfig": "! peer config"}
    desired = {("BLUE", "SW1"): {"vrfName": "BLUE", "switchId": "SW1", "attach": True, VrfAttachmentManager.clear_vlan_id_intent_key: True}}
    current = {("BLUE", "SW1"): source, ("BLUE", "SW2"): peer}
    expanded = VrfAttachmentManager.expand_desired_attachments_with_vpc_peers(desired, current.values())

    primary, inferred = plan("vrf", current, expanded, state)

    assert primary["switchId"] == "SW1" and inferred["switchId"] == "SW2"
    assert "vlanId" not in primary and "vlanId" not in inferred
    assert inferred["instanceValues"] == peer["instanceValues"]
    assert inferred["extraConfig"] == peer["extraConfig"]


def test_vpc_vrf_noop_does_not_validate_untouched_incomplete_peer_loopback():
    source = {**attachment("vrf"), "peerSwitchId": "SW2"}
    peer = {**source, "switchId": "SW2", "peerSwitchId": "SW1", "instanceValues": {"loopbackId": 0}}
    desired = {("BLUE", "SW1"): {"vrfName": "BLUE", "switchId": "SW1", "attach": True}}
    current = {("BLUE", "SW1"): source, ("BLUE", "SW2"): peer}
    expanded = VrfAttachmentManager.expand_desired_attachments_with_vpc_peers(desired, current.values())
    assert [row["switchId"] for row in plan("vrf", current, expanded, "replaced")] == ["SW1"]


def test_vpc_merged_omission_is_a_noop_for_both_peers():
    current = _vpc_attachments()
    desired = {("BLUE", "A"): {"networkName": "BLUE", "switchId": "A", "attach": True}}
    controller = _NetworkOptionMergeController(current, "standalone")
    pre, post = _apply_vpc_phases(controller, "merged", desired, current)
    assert not pre.get("payloads") and not post.get("payloads") and not controller.calls


@pytest.mark.parametrize("kind", ["network", "vrf"])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("peer_in_readback", [False, True])
def test_inferred_unattached_vpc_peer_never_inherits_switch_local_settings(kind, state, peer_in_readback):
    name_field = f"{kind}Name"
    source = {key: value for key, value in attachment(kind).items() if key not in ("status", "switchName")}
    source_key = ("BLUE", "SW1")
    peer_key = ("BLUE", "SW2")
    desired = {source_key: source}
    readback = [{name_field: "BLUE", "switchId": "SW1", "peerSwitchId": "SW2", "attach": False}]
    if peer_in_readback:
        readback.append(
            {
                name_field: "BLUE",
                "switchId": "SW2",
                "peerSwitchId": "SW1",
                "attach": False,
                "vlanId": 2101,
                "instanceValues": source["instanceValues"],
                "extraConfig": "! not an active binding",
            }
        )
    manager = NetworkAttachmentManager if kind == "network" else VrfAttachmentManager
    expected_peer = {name_field: "BLUE", "switchId": "SW2", "attach": True}
    if kind == "network":
        expected_peer["interfaces"] = []
    else:
        expected_peer["vlanId"] = source["vlanId"]

    expanded = manager.expand_desired_attachments_with_vpc_peers(desired, readback)

    assert plan(kind, {}, expanded, state) == [source, expected_peer]

    saved = {
        source_key: {**source, "peerSwitchId": "SW2"},
        peer_key: {**expected_peer, "peerSwitchId": "SW1", "vlanId": expected_peer.get("vlanId", 2101)},
    }
    assert plan(kind, saved, manager.expand_desired_attachments_with_vpc_peers(desired, saved.values()), state) == []


def test_inferred_unattached_vrf_peer_keeps_resource_wide_no_vlan_intent():
    intent = VrfAttachmentManager.clear_vlan_id_intent_key
    source = {"vrfName": "BLUE", "switchId": "SW1", "attach": True, intent: True, "extraConfig": "! only SW1"}
    details = [{"vrfName": "BLUE", "switchId": "SW1", "peerSwitchId": "SW2", "attach": False}]

    expanded = VrfAttachmentManager.expand_desired_attachments_with_vpc_peers({("BLUE", "SW1"): source}, details)

    assert expanded[("BLUE", "SW2")] == {"vrfName": "BLUE", "switchId": "SW2", "attach": True, intent: True}


@pytest.mark.parametrize("scope", ["standalone", "msd", "mcfg"])
@pytest.mark.parametrize("check_mode", [False, True])
@pytest.mark.parametrize("deploy", [False, True])
def test_confirmed_first_network_vpc_attach_posts_only_source_on_apply_and_preview(scope, check_mode, deploy):
    source_key, peer_key = ("BLUE", "A"), ("BLUE", "B")
    inventory = {
        source_key: {"networkName": "BLUE", "switchId": "A", "peerSwitchId": "B", "attach": False, "status": "notApplicable"},
        peer_key: {"networkName": "BLUE", "switchId": "B", "peerSwitchId": "A", "attach": False, "status": "notApplicable"},
    }
    source = {
        "networkName": "BLUE",
        "switchId": "A",
        "attach": True,
        "vlanId": 2450,
        "interfaces": [{"mode": "trunk", "interfaceRange": "Ethernet1/1", "nativeVlan": False}],
        "instanceValues": {"sviEnabled": False},
        "extraConfig": "! only A",
    }
    desired = {source_key: source}
    controller = _NetworkOptionMergeController(inventory, scope, check=check_mode)

    post = controller.manager.apply_phase(
        {"state": "merged", "config": [{"network_name": "BLUE", "deploy": deploy}]},
        controller.strategy,
        "post",
        desired,
        ["BLUE"],
        {},
        list(inventory.values()),
    )

    if check_mode:
        assert not controller.calls
        assert post["check_mode_attachment_payloads"] == [source]
    else:
        (payloads,) = [call["data"]["attachments"] for call in controller.calls if not call["operation_type"].is_read_only()]
        assert payloads == [source]
    assert post["deploy_targets"] == ({"BLUE": {"A", "B"}} if deploy else {})


def test_vpc_missing_inferred_peer_ports_never_become_a_clear():
    current = _vpc_attachments()
    current[("BLUE", "A")]["interfaces"] = []
    current[("BLUE", "B")].pop("interfaces")
    source = {"networkName": "BLUE", "switchId": "A", "attach": True}
    desired = {("BLUE", "A"): source}
    controller = _NetworkOptionMergeController(current, "mcfg")

    for state in ("merged", "staged"):
        pre, post = _apply_vpc_phases(controller, state, desired, current)
        assert not pre.get("payloads") and not post.get("payloads") and not controller.calls

    source["instanceValues"] = {"sviEnabled": False}
    pre, post = _apply_vpc_phases(controller, "staged", desired, current)
    assert not pre.get("payloads")
    assert [row["switchId"] for row in post["payloads"]] == ["A"]
    controller.calls.clear()

    source["vlanId"] = 2451
    pre, post = _apply_vpc_phases(controller, "staged", desired, current)
    assert not pre.get("payloads")
    assert [(row["switchId"], row["vlanId"]) for row in post["payloads"]] == [("A", 2451)]
    assert controller.readback()[("BLUE", "B")] == current[("BLUE", "B")]


@pytest.mark.parametrize("scope", ["standalone", "msd", "mcfg"])
@pytest.mark.parametrize("version", ["4.2.1.10", "4.3.1.175"])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "staged"])
@pytest.mark.parametrize("count", [1, 2000])
def test_network_partial_option_removals_send_one_batch_with_retained_values(scope, version, state, count):
    from ansible_collections.cisco.nd.plugins.module_utils.enums import OperationType

    current, desired = {}, {}
    retained_options = {"sviEnabled": False, "switchRouteTargetExport": ["65000:2"]}
    requested_options = {"switchRouteTargetImport": []} if state == "merged" else retained_options
    for index in range(count):
        name = "BLUE" + str(index)
        key = (name, "SW1")
        current[key] = {**attachment("network"), "networkName": name, "vlanId": 2001 + index, "interfaces": []}
        desired[key] = {"networkName": name, "switchId": "SW1", "attach": True, "instanceValues": requested_options}
    controller = _NetworkOptionMergeController(current, scope, version=version)
    before = deepcopy(desired)
    payloads = plan("network", current, desired, state)
    controller.manager.post_network_attachments({}, controller.strategy, payloads, {}, OperationType.CREATE)
    assert desired == before
    (call,) = controller.calls
    rows = call["data"]["attachments"]
    assert len(rows) == count
    for row in rows:
        assert row["instanceValues"] == {**retained_options, **requested_options}
        assert row["attach"] is True
        assert row["interfaces"] == []
        assert row["extraConfig"] == ("! retained" if state == "merged" else "")


@pytest.mark.parametrize("scope", ["standalone", "msd", "mcfg"])
@pytest.mark.parametrize("version", ["4.2.1.10", "4.3.1.175"])
@pytest.mark.parametrize("state", ["merged", "replaced", "overridden"])
@pytest.mark.parametrize("options", [{}, {"switchRouteTargetImport": []}, {"switchRouteTargetImport": [], "sviEnabled": True, "dpuSecure": False}])
@pytest.mark.parametrize("count", [1, 2000])
def test_completely_empty_network_options_clear_in_one_batch_without_a_restore(scope, version, state, options, count):
    from ansible_collections.cisco.nd.plugins.module_utils.enums import OperationType

    current, desired = {}, {}
    for index in range(count):
        name = "BLUE" + str(index)
        key = (name, "SW1")
        current[key] = {**attachment("network"), "networkName": name, "interfaces": [], "instanceValues": {"switchRouteTargetImport": ["65000:1"]}}
        desired[key] = {"networkName": name, "switchId": "SW1", "attach": True, "instanceValues": deepcopy(options)}
    controller = _NetworkOptionMergeController(current, scope, version=version)
    payloads = plan("network", current, desired, state)
    controller.manager.post_network_attachments({}, controller.strategy, payloads, {}, OperationType.CREATE)
    assert len(controller.calls) == 1
    assert len(controller.calls[0]["data"]["attachments"]) == count
    assert all(row["instanceValues"] == {} for row in controller.calls[0]["data"]["attachments"])
    assert plan("network", controller.readback(), desired, state) == []


def test_network_partial_option_update_reports_controller_failure():
    from ansible_collections.cisco.nd.plugins.module_utils.enums import OperationType

    current = attachment("network")
    current["interfaces"] = []
    desired = {"networkName": "BLUE", "switchId": "SW1", "attach": True, "instanceValues": {"switchRouteTargetImport": []}}
    payloads = plan("network", {("BLUE", "SW1"): current}, {("BLUE", "SW1"): desired})
    controller = _NetworkOptionMergeController({("BLUE", "SW1"): current}, "standalone", reject=True)
    with pytest.raises(Exception, match="Network attachment failed"):
        controller.manager.post_network_attachments({}, controller.strategy, payloads, {}, OperationType.CREATE)
    assert len(controller.calls) == 1


def test_network_partial_option_update_check_mode_previews_only_the_effective_payload():
    from ansible_collections.cisco.nd.plugins.module_utils.enums import OperationType

    current = attachment("network")
    desired = {"networkName": "BLUE", "switchId": "SW1", "attach": True, "instanceValues": {"switchRouteTargetImport": []}}
    controller = _NetworkOptionMergeController({("BLUE", "SW1"): current}, "standalone", check=True)
    payloads = plan("network", {("BLUE", "SW1"): current}, {("BLUE", "SW1"): desired})
    trace = controller.manager.post_network_attachments({}, controller.strategy, payloads, {}, OperationType.CREATE)
    assert controller.calls == []
    assert set(trace) == {"changed", "failed", "deploy_targets", "payloads", "check_mode_attachment_payloads"}
    (payload,) = trace["check_mode_attachment_payloads"]
    assert payload["instanceValues"] == {"sviEnabled": False, "switchRouteTargetImport": [], "switchRouteTargetExport": ["65000:2"]}
    assert payload["interfaces"] == current["interfaces"]
