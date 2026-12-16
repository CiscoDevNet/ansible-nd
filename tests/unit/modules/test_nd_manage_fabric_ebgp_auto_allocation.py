# Copyright: (c) 2026, Cisco and/or its affiliates.

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Exercise eBGP fabric merges and config actions through the module entry points."""

from __future__ import annotations

import json
from copy import deepcopy
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest
from ansible.module_utils import basic

from ansible_collections.cisco.nd.plugins.module_utils.rest import sender_nd
from ansible_collections.cisco.nd.plugins.modules import nd_manage_fabric_ai_ebgp_vxlan, nd_manage_fabric_ebgp_vxlan

FABRICS_PATH = "/api/v1/manage/fabrics"
FABRIC_PATH = f"{FABRICS_PATH}/fabric1"


@pytest.fixture(
    params=(
        pytest.param((nd_manage_fabric_ebgp_vxlan, "vxlanEbgp"), id="ebgp"),
        pytest.param((nd_manage_fabric_ai_ebgp_vxlan, "aimlVxlanEbgp"), id="ai-ebgp"),
    )
)
def run_merge(request, monkeypatch, capsys):
    """Use native Ansible argument loading and record every HTTPAPI request."""
    module, fabric_type = request.param

    def run(management, *, observed_mode="sameTierAS", check_mode=False):
        observed_management = {"type": fabric_type, "bgpAsn": "65001", "bgpAsMode": observed_mode}
        if observed_mode == "multiAS":
            observed_management["bgpAsnAutoAllocation"] = True
        fabric = {"name": "fabric1", "category": "fabric", "management": observed_management}
        responses = {
            ("GET", FABRICS_PATH): {"fabrics": [fabric]},
            ("GET", FABRIC_PATH): fabric,
            ("GET", f"{FABRIC_PATH}/switches"): {"switches": [{"switchId": "fixture-switch"}]},
            ("PUT", FABRIC_PATH): {},
            ("POST", f"{FABRIC_PATH}/actions/configSave"): {},
            ("POST", f"{FABRIC_PATH}/actions/deploy"): {},
        }

        def send_request(method, path, _data=None):
            result = responses[(method, urlsplit(path).path)]
            return {"DATA": deepcopy(result), "MESSAGE": "OK", "RETURN_CODE": 200, "METHOD": method, "REQUEST_PATH": path}

        connection = Mock()
        connection.get_product_version.return_value = "4.3.1"
        connection.get_build_version.return_value = "4.3.1.175"
        connection.send_request.side_effect = send_request
        monkeypatch.setattr(sender_nd, "Connection", Mock(return_value=connection))

        args = {
            "state": "merged",
            "config": [{"fabric_name": "fabric1", "management": management}],
            "config_actions": {"save": True, "deploy": True, "type": "global"},
            "output_level": "normal",
            "_ansible_check_mode": check_mode,
        }
        monkeypatch.setattr(basic, "_ANSIBLE_ARGS", json.dumps({"ANSIBLE_MODULE_ARGS": args}).encode())
        if hasattr(basic, "_ANSIBLE_PROFILE"):
            monkeypatch.setattr(basic, "_ANSIBLE_PROFILE", "legacy")
            monkeypatch.setattr(basic, "_PARSED_MODULE_ARGS", None)

        with pytest.raises(SystemExit) as exit_json:
            module.main()
        result = json.loads(capsys.readouterr().out)
        assert exit_json.value.code == 0, result
        return result, [call.args for call in connection.send_request.call_args_list]

    return run


@pytest.mark.parametrize("auto_allocation", (False, True))
@pytest.mark.parametrize("check_mode", (False, True))
def test_same_tier_as_allocation_only_merge_sends_no_writes(run_merge, auto_allocation, check_mode) -> None:
    """An omitted mode inherits Same-Tier-AS before planning config actions."""
    result, requests = run_merge({"bgp_asn_auto_allocation": auto_allocation}, check_mode=check_mode)

    assert result["changed"] is False
    assert result["diff"] == []
    assert [(method, urlsplit(path).path) for method, path, *_body in requests] == [("GET", FABRICS_PATH), ("GET", FABRIC_PATH)]


@pytest.mark.parametrize(
    "observed_mode,management,expected_management",
    (
        pytest.param("sameTierAS", {"bgp_max_path": 3}, {"bgpAsMode": "sameTierAS", "bgpMaxPath": 3}, id="other-change"),
        pytest.param("multiAS", {}, {"bgpAsMode": "multiAS", "bgpAsnAutoAllocation": False}, id="existing-multi-as"),
        pytest.param("sameTierAS", {"bgp_as_mode": "multiAS"}, {"bgpAsMode": "multiAS", "bgpAsnAutoAllocation": False}, id="switch-to-multi-as"),
    ),
)
def test_bgp_merge_sends_applicable_changes_and_config_actions(run_merge, observed_mode, management, expected_management) -> None:
    """Applicable changes still produce the fabric PUT, save, and global deploy."""
    result, requests = run_merge({**management, "bgp_asn_auto_allocation": False}, observed_mode=observed_mode)
    writes = [request for request in requests if request[0] != "GET"]

    assert result["changed"] is True
    assert [(method, urlsplit(path).path) for method, path, *_body in writes] == [
        ("PUT", FABRIC_PATH),
        ("POST", f"{FABRIC_PATH}/actions/configSave"),
        ("POST", f"{FABRIC_PATH}/actions/deploy"),
    ]
    payload = json.loads(writes[0][2])["management"]
    assert {field: payload[field] for field in expected_management} == expected_management
    if observed_mode == "sameTierAS" and "bgp_as_mode" not in management:
        assert "bgpAsnAutoAllocation" not in payload
