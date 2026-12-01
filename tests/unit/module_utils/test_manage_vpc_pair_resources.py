# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Mike Wiebe (@mikewiebe) mwiebe@cisco.com
# Copyright: (c) 2026, Sivakami S <sivakasi@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Unit tests for the vPC pair state-machine resource service."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from ansible_collections.cisco.nd.plugins.module_utils.manage_vpc_pair import actions, resources, validation
from ansible_collections.cisco.nd.plugins.module_utils.manage_vpc_pair.exceptions import VpcPairResourceError
from ansible_collections.cisco.nd.plugins.module_utils.manage_vpc_pair.resources import (
    VpcPairStateMachine,
)
from ansible_collections.cisco.nd.plugins.module_utils.manage_vpc_pair.runner import run_vpc_module
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vpc_pair.vpc_pair_model import VpcPairModel
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import NDConfigCollection
from ansible_collections.cisco.nd.plugins.module_utils.nd_output import NDOutput


def test_vpc_override_deletions_respect_override_exceptions():
    """An override exception must retain its pair while other stale pairs are deleted."""
    retained_identifier = ("SERIAL1", "SERIAL2")
    deleted_identifier = ("SERIAL3", "SERIAL4")
    retained_item = Mock()
    deleted_item = Mock()
    deleted_item.model_dump.return_value = {
        "switchId": "SERIAL3",
        "peerSwitchId": "SERIAL4",
    }

    state_machine = object.__new__(VpcPairStateMachine)
    state_machine.previous = Mock()
    state_machine.previous.get_diff_identifiers.return_value = [
        retained_identifier,
        deleted_identifier,
    ]
    state_machine.proposed = Mock()
    state_machine.existing = Mock()
    state_machine.existing.get.side_effect = {
        retained_identifier: retained_item,
        deleted_identifier: deleted_item,
    }.get
    state_machine.model_orchestrator = Mock()
    state_machine.model_orchestrator.delete.return_value = True
    state_machine.format_log = Mock()
    state_machine.module = SimpleNamespace(params={"ignore_errors": False})

    state_machine._manage_vpc_override_deletions([retained_identifier])

    state_machine.model_orchestrator.delete.assert_called_once_with(deleted_item)
    state_machine.existing.delete.assert_called_once_with(deleted_identifier)
    state_machine.format_log.assert_called_once_with(
        identifier=deleted_identifier,
        status="deleted",
        after_data={},
    )


def test_gathered_vpc_pairs_use_ndoutput_gathered_items_as_current():
    """NDOutput's empty after snapshot must not hide pairs from the vPC gathered result."""
    pair = VpcPairModel.from_response({"switchId": "SER-A", "peerSwitchId": "SER-B"})
    collection = NDConfigCollection(model_class=VpcPairModel, items=[pair])
    module = SimpleNamespace(params={"state": "gathered", "config": []}, check_mode=False)

    state_machine = object.__new__(VpcPairStateMachine)
    state_machine.module = module
    state_machine.state = "gathered"
    state_machine.output = NDOutput("normal", state="gathered")
    state_machine.before = collection
    state_machine.existing = collection
    state_machine.proposed = NDConfigCollection(model_class=VpcPairModel)
    state_machine.logs = []
    state_machine.result = {}

    result = run_vpc_module(state_machine)

    assert result["after"] == []
    assert result["current"] == [{"switch_id": "SER-A", "peer_switch_id": "SER-B", "use_virtual_peer_link": False}]
    assert result["gathered"]["vpc_pairs"] == result["current"]


def _make_nrm(logs):
    """Build a duck-typed stand-in for VpcPairStateMachine, sufficient for _refresh_after_state."""
    module = MagicMock()
    module.params = {"state": "deleted", "verify": {"enabled": True, "retries": 1, "timeout": 30}}
    module.check_mode = False
    model_orchestrator = MagicMock()
    model_orchestrator.query_all.side_effect = RuntimeError("list query failed")
    return SimpleNamespace(
        module=module,
        logs=logs,
        model_orchestrator=model_orchestrator,
        model_class=MagicMock(),
        existing=None,
    )


def test_manage_vpc_pair_resources_00010_refresh_failure_after_real_change_reports_changed_true():
    """A post-apply refresh failure after a write already succeeded must carry changed=True, not default False."""
    nrm = _make_nrm(logs=[{"identifier": ("SW-A", "SW-B"), "status": "deleted"}])

    with pytest.raises(VpcPairResourceError) as exc:
        resources.VpcPairStateMachine._refresh_after_state(nrm)

    assert exc.value.details["changed"] is True


def test_manage_vpc_pair_resources_00020_refresh_failure_with_no_logged_change_reports_changed_false():
    """A refresh failure with nothing logged as created/updated/deleted reports changed=False."""
    nrm = _make_nrm(logs=[])

    with pytest.raises(VpcPairResourceError) as exc:
        resources.VpcPairStateMachine._refresh_after_state(nrm)

    assert exc.value.details["changed"] is False


@pytest.mark.parametrize("check_mode", [False, True])
def test_manage_vpc_pair_resources_00030_fabric_peering_check_runs_before_no_diff_decision(check_mode, monkeypatch):
    """Unsupported fabric peering is reported from raw intent even when the pair needs no write."""
    requested = VpcPairModel.from_config({"switch_id": "SER-A", "peer_switch_id": "SER-B", "use_virtual_peer_link": True})
    existing = VpcPairModel.from_response({"switchId": "SER-A", "peerSwitchId": "SER-B", "useVirtualPeerLink": True})
    warnings = []
    module = SimpleNamespace(params={"fabric_name": "fab1", "state": "merged"}, check_mode=check_mode, warn=warnings.append)

    state_machine = object.__new__(VpcPairStateMachine)
    state_machine.module = module
    state_machine.proposed = NDConfigCollection(model_class=VpcPairModel, items=[requested])
    state_machine.existing = NDConfigCollection(model_class=VpcPairModel, items=[existing])
    state_machine.model_orchestrator = Mock()
    state_machine.logs = []
    state_machine.fabric_type = None
    state_machine.fabric_peering_support = {}

    looked_up = []

    def _support_lookup(nd_v2, fabric_name, switch_id, component_type, timeout=None):
        looked_up.append(switch_id)
        return {"isVpcFabricPeeringSupported": False, "status": "Unsupported on this platform"}

    monkeypatch.setattr(actions, "NDModuleV2", lambda module: object())
    monkeypatch.setattr(validation, "_get_pairing_support_details", _support_lookup)

    state_machine._manage_create_update_state("merged", [])

    assert looked_up == ["SER-A", "SER-B"]
    assert len([warning for warning in warnings if "VPC fabric peering is not supported" in warning]) == 2
    assert [log["status"] for log in state_machine.logs] == ["no_change"]
    state_machine.model_orchestrator.create.assert_not_called()
    state_machine.model_orchestrator.update.assert_not_called()


def _run_unsupported_virtual_peer_link_create(monkeypatch, check_mode):
    requested = VpcPairModel.from_config({"switch_id": "SER-A", "peer_switch_id": "SER-B", "use_virtual_peer_link": True})
    warnings = []
    module = SimpleNamespace(params={"fabric_name": "fab1", "state": "merged"}, check_mode=check_mode, warn=warnings.append)

    state_machine = object.__new__(VpcPairStateMachine)
    state_machine.module = module
    state_machine.proposed = NDConfigCollection(model_class=VpcPairModel, items=[requested])
    state_machine.existing = NDConfigCollection(model_class=VpcPairModel, items=[])
    state_machine.sent = NDConfigCollection(model_class=VpcPairModel, items=[])
    state_machine.model_orchestrator = Mock()
    state_machine.model_orchestrator.create.return_value = {}
    state_machine.logs = []
    state_machine.fabric_type = None
    state_machine.fabric_peering_support = {}
    state_machine.existing_config = {}
    state_machine.proposed_config = {}

    direct_lookups = []

    def _direct_vpc_pair(nd_v2, fabric_name, switch_id, timeout=None):
        direct_lookups.append(switch_id)
        return {"switchId": "SER-A", "peerSwitchId": "SER-B", "useVirtualPeerLink": False}

    monkeypatch.setattr(actions, "NDModuleV2", lambda module: object())
    monkeypatch.setattr(
        validation,
        "_get_pairing_support_details",
        lambda nd_v2, fabric_name, switch_id, component_type, timeout=None: {"isVpcFabricPeeringSupported": False, "status": "Unsupported"},
    )
    monkeypatch.setattr(actions, "_get_direct_vpc_pair", _direct_vpc_pair)

    state_machine._manage_create_update_state("merged", [])
    return state_machine, warnings, direct_lookups


def test_manage_vpc_pair_resources_00040_create_warns_virtual_peer_link_was_ignored(monkeypatch):
    """ND accepts the pair but stores useVirtualPeerLink=false, so the run says the option was ignored."""
    state_machine, warnings, direct_lookups = _run_unsupported_virtual_peer_link_create(monkeypatch, check_mode=False)

    state_machine.model_orchestrator.create.assert_called_once()
    assert direct_lookups == ["SER-A"]
    assert [log["status"] for log in state_machine.logs] == ["created"]
    assert len([warning for warning in warnings if "VPC fabric peering is not supported" in warning]) == 2
    ignored = [warning for warning in warnings if "use_virtual_peer_link=true was ignored" in warning]
    assert len(ignored) == 1 and "SER-A/SER-B" in ignored[0]


def test_manage_vpc_pair_resources_00050_check_mode_warnings_mirror_real_run(monkeypatch):
    """Check mode reports the same status and the same warnings as a real run, without the post-write lookup."""
    real, real_warnings, _ = _run_unsupported_virtual_peer_link_create(monkeypatch, check_mode=False)
    check, check_warnings, check_lookups = _run_unsupported_virtual_peer_link_create(monkeypatch, check_mode=True)

    assert check_lookups == []
    assert [log["status"] for log in check.logs] == [log["status"] for log in real.logs] == ["created"]
    assert len(check_warnings) == len(real_warnings) == 3
    assert check_warnings[:2] == real_warnings[:2]
    assert "use_virtual_peer_link=true was ignored for vPC pair SER-A/SER-B" in real_warnings[2]
    assert "use_virtual_peer_link=true would be ignored for vPC pair SER-A/SER-B" in check_warnings[2]
