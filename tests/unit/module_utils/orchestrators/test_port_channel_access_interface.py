# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for port_channel_access_interface orchestrator.

Verifies that `PortChannelAccessInterfaceOrchestrator` correctly:
- declares the right `model_class` and `_managed_policy_types`
- inherits bulk-support flags from `PortChannelBaseOrchestrator`
- filters fabric-wide interface results to `interfaceType: "portChannel"` plus the managed
  policy types (so non-port-channel and other-flavor port-channels are excluded)
- propagates `RuntimeError` from the inherited `validate_prerequisites` path

Uses the file-based `Sender` from `tests/unit/module_utils/sender_file.py` as the
`sender` dependency injected into a real `RestSend`. Responses are read from
`tests/unit/module_utils/fixtures/fixture_data/test_port_channel_access_interface.json`.
"""

# pylint: disable=line-too-long
# pylint: disable=protected-access
# pylint: disable=redefined-outer-name
# pylint: disable=too-many-lines
# pylint: disable=assignment-from-no-return
# pylint: disable=use-implicit-booleaness-not-comparison

from __future__ import annotations

import inspect

import pytest
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.port_channel_access_interface import (
    PortChannelAccessConfigDataModel,
    PortChannelAccessInterfaceModel,
    PortChannelAccessNetworkOSModel,
    PortChannelAccessPolicyModel,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.port_channel_access_interface import (
    PortChannelAccessInterfaceOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface import NDBaseInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import (
    ResponseHandler,
)
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.tests.unit.module_utils.common_utils import (
    does_not_raise,
)
from ansible_collections.cisco.nd.tests.unit.module_utils.fixtures.load_fixture import (
    load_fixture,
)
from ansible_collections.cisco.nd.tests.unit.module_utils.mock_ansible_module import (
    MockAnsibleModule,
)
from ansible_collections.cisco.nd.tests.unit.module_utils.response_generator import (
    ResponseGenerator,
)
from ansible_collections.cisco.nd.tests.unit.module_utils.sender_file import Sender


def responses_pc_access(key: str):
    """Load fixture data for the orchestrator's test_port_channel_access_interface.json file."""
    return load_fixture("test_port_channel_access_interface")[key]


def _build_rest_send(
    gen_responses: ResponseGenerator,
    fabric_name: str = "fabric_1",
    state: str | None = None,
    config: list[dict] | None = None,
    check_mode: bool = False,
) -> RestSend:
    """Build a RestSend wired to the file-based Sender and the real ResponseHandler.

    `state` and `config` populate `rest_send.params` so `query_all`'s `_switches_to_query` scoping
    (fabric-wide for `overridden`, config-scoped otherwise) can be exercised. `check_mode` drives
    `rest_send.check_mode` so the member-availability preflight's check-mode behavior can be exercised.
    """
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = gen_responses

    response_handler = ResponseHandler()
    response_handler.response = {"RETURN_CODE": 200, "MESSAGE": "OK"}
    response_handler.verb = HttpVerbEnum.GET
    response_handler.commit()

    params: dict = {"check_mode": check_mode, "fabric_name": fabric_name}
    if state is not None:
        params["state"] = state
    if config is not None:
        params["config"] = config

    rest_send = RestSend(params)
    rest_send.sender = sender
    rest_send.response_handler = response_handler
    rest_send.unit_test = True
    rest_send.timeout = 1
    return rest_send


def _build_orchestrator(
    gen_responses: ResponseGenerator,
    fabric_name: str = "fabric_1",
    state: str | None = None,
    config: list[dict] | None = None,
) -> PortChannelAccessInterfaceOrchestrator:
    """Construct an orchestrator with the file-based RestSend injected."""
    rest_send = _build_rest_send(gen_responses, fabric_name=fabric_name, state=state, config=config)
    return PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)


def _build_pc_model(
    switch_ip: str = "192.168.1.1",
    interface_name: str = "port-channel501",
    include_config: bool = True,
    ports: list[str] | None = None,
) -> PortChannelAccessInterfaceModel:
    """Build a minimal `PortChannelAccessInterfaceModel` instance for CRUD tests. `ports` defaults to `["Ethernet1/1"]`."""
    kwargs: dict = {"switch_ip": switch_ip, "interface_name": interface_name}
    if include_config:
        kwargs["config_data"] = PortChannelAccessConfigDataModel(
            network_os=PortChannelAccessNetworkOSModel(
                policy=PortChannelAccessPolicyModel(
                    admin_state=True,
                    access_vlan=100,
                    port_channel_mode="active",
                    ports=ports if ports is not None else ["Ethernet1/1"],
                ),
            ),
        )
    return PortChannelAccessInterfaceModel(**kwargs)


def _build_xe_pc_model(
    interface_name: str = "port-channel101",
    ports: list[str] | None = None,
    switch_ip: str = "192.168.1.1",
) -> PortChannelAccessInterfaceModel:
    """Build an IOS-XE `iosXeAccessPoHost` model (members default to `["GigabitEthernet1/0/2"]`)."""
    return PortChannelAccessInterfaceModel.from_config(
        {
            "switch_ip": switch_ip,
            "interface_name": interface_name,
            "config_data": {
                "network_os": {
                    "network_os_type": "ios-xe",
                    "policy": {
                        "access_vlan": 100,
                        "ports": (ports if ports is not None else ["GigabitEthernet1/0/2"]),
                    },
                }
            },
        }
    )


@pytest.mark.parametrize("check_mode", [False, True])
def test_absent_access_delete_does_not_deploy_staged_trunk_port_channel(monkeypatch, check_mode: bool) -> None:
    """A port-channel hidden by the access policy filter remains owned by trunk."""

    rest_send = _build_rest_send(ResponseGenerator(iter(())), state="deleted", check_mode=check_mode)
    orchestrator = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    orchestrator.deploy = True
    monkeypatch.setattr(PortChannelAccessInterfaceOrchestrator, "_resolve_switch_id", lambda self, switch_ip: "FDO11111AAA")
    orchestrator._switch_interfaces_cache["FDO11111AAA"] = {
        "port-channel997": {
            "interfaceName": "port-channel997",
            "interfaceType": "portChannel",
            "configData": {"networkOS": {"policy": {"policyType": "trunkPoHost", "description": "staged trunk change"}}},
        }
    }
    snapshot = orchestrator.state_snapshot
    snapshot._interfaces_by_switch["FDO11111AAA"] = dict(orchestrator._switch_interfaces_cache["FDO11111AAA"])
    snapshot._original_interfaces_by_switch["FDO11111AAA"] = dict(orchestrator._switch_interfaces_cache["FDO11111AAA"])
    snapshot._revisions_by_switch["FDO11111AAA"] = 1

    access_delete = _build_pc_model(interface_name="port-channel997", include_config=False)
    assert orchestrator.reconcile_absent_deletes([access_delete]) is False
    assert orchestrator._pending_deploys == []
    assert rest_send.response_count == 0


@pytest.mark.parametrize(
    "interface_type,policy_type,template_name,expected",
    [
        ("portChannel", "userDefined", "interface_delete", True),
        ("portChannel", "userDefined", "other_template", False),
        ("portChannel", "trunkPoHost", "interface_delete", False),
        ("ethernet", "userDefined", "interface_delete", False),
    ],
)
def test_absent_access_delete_accepts_only_port_channel_deletion_echo(interface_type, policy_type, template_name, expected) -> None:
    """A discovered delete marker can replay, but a foreign policy cannot."""

    orchestrator = _build_orchestrator(ResponseGenerator(iter(())), state="deleted")
    record = {
        "interfaceName": "Port-channel982",
        "interfaceType": interface_type,
        "configData": {"networkOS": {"policy": {"policyType": policy_type, "templateName": template_name}}},
    }

    assert orchestrator._can_replay_absent_delete(record) is expected


def test_absent_port_channel_preview_detects_missing_delete_tombstone() -> None:
    """Running Po plus empty expected/pending config needs an exact repeat remove."""

    preview = {
        "configurationDiffs": [
            {
                "interfaceName": "port-channel982",
                "switchId": "FDO11111AAA",
                "status": "success",
                "combinedConfigs": [
                    {"configType": "running", "config": "interface port-channel982\n description test\n", "lines": 2},
                    {"configType": "pending", "config": "", "lines": 0},
                    {"configType": "expected", "config": "", "lines": 0},
                ],
            }
        ]
    }

    assert PortChannelAccessInterfaceOrchestrator._staged_remove_needs_reissue(preview, "port-channel982") is True
    preview["configurationDiffs"][0]["combinedConfigs"][0]["config"] = "interface port-channel983\n"
    with pytest.raises(RuntimeError, match="running identity"):
        PortChannelAccessInterfaceOrchestrator._staged_remove_needs_reissue(preview, "port-channel982")


def test_absent_port_channel_preview_accepts_exact_undiscovered_sentinel() -> None:
    """ND's one-line not-discovered message is not a running Po config."""

    preview = {
        "configurationDiffs": [
            {
                "combinedConfigs": [
                    {"configType": "running", "config": "Interface is not discovered. Current configuration is not available", "lines": 1},
                    {"configType": "pending", "config": "", "lines": 0},
                    {"configType": "expected", "config": "", "lines": 0},
                ]
            }
        ]
    }

    assert PortChannelAccessInterfaceOrchestrator._staged_remove_needs_reissue(preview, "port-channel501") is False
    preview["configurationDiffs"][0]["combinedConfigs"][0]["config"] = "Interface is not discovered. Current configuration is not available!"
    with pytest.raises(RuntimeError, match="running identity"):
        PortChannelAccessInterfaceOrchestrator._staged_remove_needs_reissue(preview, "port-channel501")


def test_absent_port_channel_empty_preview_is_converged(monkeypatch) -> None:
    """An already-removed Po has no row and must not cause a repeat remove."""

    orchestrator = _build_orchestrator(ResponseGenerator(iter(())), state="deleted")
    orchestrator.deploy = True
    monkeypatch.setattr(orchestrator, "_resolve_switch_id", lambda switch_ip: "FDO11111AAA")
    monkeypatch.setattr(orchestrator, "_switch_interfaces", lambda switch_id: {})
    monkeypatch.setattr(orchestrator, "_preview_interfaces", lambda payload: {"configurationDiffs": []})
    monkeypatch.setattr(
        orchestrator,
        "_reissue_absent_remove",
        lambda name, switch_id: pytest.fail("An empty preview must not trigger a repeat remove"),
    )
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "reconcile_absent_deletes", lambda self, models: False)

    assert orchestrator.reconcile_absent_deletes([_build_pc_model(interface_name="port-channel982", include_config=False)]) is False


@pytest.mark.parametrize(
    "pending,accepted",
    [
        ("no interface port-channel982\nconfigure terminal\n", True),
        ("interface port-channel982\nshutdown\n", False),
        ("no interface port-channel982\nshutdown\n", False),
        ("no interface port-channel982\ninterface ethernet1/99\nno channel-group 982 force mode active\n", False),
    ],
)
def test_absent_port_channel_replay_requires_exact_safe_delete_cli(monkeypatch, pending: str, accepted: bool) -> None:
    """A successful preview row alone cannot authorize arbitrary pending CLI."""

    orchestrator = _build_orchestrator(ResponseGenerator(iter(())), state="deleted")
    orchestrator.deploy = True
    tombstone = {
        "interfaceName": "port-channel982",
        "interfaceType": "portChannel",
        "switchId": "FDO11111AAA",
        "configData": {"networkOS": {"networkOSType": "nx-os", "policy": {"policyType": "userDefined", "templateName": "interface_delete"}}},
    }
    preview = {
        "configurationDiffs": [
            {
                "interfaceName": "port-channel982",
                "switchId": "FDO11111AAA",
                "status": "success",
                "combinedConfigs": [
                    {"configType": "running", "config": "interface port-channel982\n", "lines": 1},
                    {"configType": "pending", "config": pending, "lines": len(pending.splitlines())},
                ],
            }
        ]
    }
    monkeypatch.setattr(orchestrator, "_resolve_switch_id", lambda switch_ip: "FDO11111AAA")
    monkeypatch.setattr(orchestrator, "_switch_interfaces", lambda switch_id: {"port-channel982": tombstone})
    monkeypatch.setattr(orchestrator, "_preview_interfaces", lambda payload: preview)
    monkeypatch.setattr(NDBaseInterfaceOrchestrator, "reconcile_absent_deletes", lambda self, models: False)
    model = _build_pc_model(interface_name="port-channel982", include_config=False)

    if accepted:
        assert orchestrator.reconcile_absent_deletes([model]) is False
    else:
        with pytest.raises(RuntimeError, match="does not prove removal|unproven"):
            orchestrator.reconcile_absent_deletes([model])
    assert orchestrator._pending_deploys == []


def test_absent_port_channel_replay_proves_its_own_member_detach() -> None:
    """Member reset CLI is eligible only when the running parent owns it."""

    orchestrator = _build_orchestrator(ResponseGenerator(iter(())), state="deleted")
    preview = {
        "configurationDiffs": [
            {
                "interfaceName": "port-channel982",
                "switchId": "FDO11111AAA",
                "combinedConfigs": [
                    {"configType": "running", "config": "interface port-channel982\ninterface Ethernet1/46\nchannel-group 982 mode active\n"},
                    {
                        "configType": "pending",
                        "config": (
                            "no interface port-channel982\ninterface Ethernet1/46\n"
                            "no channel-group 982 force mode active\nno shutdown\nconfigure terminal\n"
                        ),
                    },
                ],
            }
        ]
    }
    orchestrator._validate_pending_absent_delete(preview, "port-channel982", "FDO11111AAA")
    preview["configurationDiffs"][0]["combinedConfigs"][1]["config"] += "shutdown\n"
    with pytest.raises(RuntimeError, match="unproven"):
        orchestrator._validate_pending_absent_delete(preview, "port-channel982", "FDO11111AAA")


def _absent_delete_preview(running: str, pending: str) -> dict:
    """Build a one-row absent-delete preview for port-channel982 on FDO11111AAA."""
    return {
        "configurationDiffs": [
            {
                "interfaceName": "port-channel982",
                "switchId": "FDO11111AAA",
                "combinedConfigs": [
                    {"configType": "running", "config": running},
                    {"configType": "pending", "config": pending},
                ],
            }
        ]
    }


def test_absent_port_channel_replay_accepts_configure_terminal_between_member_stanzas() -> None:
    """ND ends each member-restore stanza with `configure terminal`, so two members put one mid-preview (issue #652).

    The running and pending CLI are the preview ND 4.2.1 and 4.3.1 returned for a staged two-member routed port-channel delete on a leaf.
    """
    orchestrator = _build_orchestrator(ResponseGenerator(iter(())), state="deleted")
    preview = _absent_delete_preview(
        running=(
            "interface port-channel982\n  description preview scope probe\n  no switchport\n  mtu 9216\n  ip address 10.49.62.1/30\n\n"
            "interface Ethernet1/46\n\n  no switchport\n  mtu 9216\n  channel-group 982 mode active\n  no shutdown\n\n"
            "interface Ethernet1/47\n\n  no switchport\n  mtu 9216\n  channel-group 982 mode active\n  no shutdown\n"
        ),
        pending=(
            "no interface port-channel982\n"
            "interface ethernet1/46\n  no channel-group 982 force mode active\n"
            "interface ethernet1/47\n  no channel-group 982 force mode active\n"
            "interface ethernet1/46\n  switchport\n  switchport mode trunk\n  switchport trunk allowed vlan none\n  mtu 9216\n"
            "  spanning-tree port type edge trunk\n  no shutdown\n"
            "configure terminal\n"
            "interface ethernet1/47\n  switchport\n  switchport mode trunk\n  switchport trunk allowed vlan none\n  mtu 9216\n"
            "  spanning-tree port type edge trunk\n  no shutdown\n"
            "configure terminal\n"
        ),
    )

    orchestrator._validate_pending_absent_delete(preview, "port-channel982", "FDO11111AAA")


def test_absent_port_channel_replay_requires_member_header_after_configure_terminal() -> None:
    """`configure terminal` ends the member context, so a following command needs a new proven member header."""
    orchestrator = _build_orchestrator(ResponseGenerator(iter(())), state="deleted")
    preview = _absent_delete_preview(
        running="interface port-channel982\ninterface Ethernet1/46\nchannel-group 982 mode active\n",
        pending=("no interface port-channel982\ninterface ethernet1/46\n  no channel-group 982 force mode active\nconfigure terminal\n  no shutdown\n"),
    )

    with pytest.raises(RuntimeError, match="unproven command 'no shutdown'"):
        orchestrator._validate_pending_absent_delete(preview, "port-channel982", "FDO11111AAA")


# The pending CLI ND 4.3.1 generated for a staged trunk port-channel delete whose member returns to a routed port (issue #652 lab capture).
_ROUTED_MEMBER_RETURN_PENDING = (
    "no interface port-channel982\n"
    "interface ethernet1/46\n"
    "  no channel-group 982 force mode active\n"
    "  no switchport trunk allowed vlan 300-400\n"
    "  no switchport trunk native vlan 199\n"
    "  no switchport mode trunk\n"
    "interface ethernet1/46\n"
    "  no switchport\n"
    "  mtu 9216\n"
    "  no shutdown\n"
    "configure terminal\n"
)


def test_absent_port_channel_replay_accepts_a_member_returning_to_a_routed_port() -> None:
    """ND returns the members of a removed port-channel to routed ports with `no switchport` (issue #697)."""
    orchestrator = _build_orchestrator(ResponseGenerator(iter(())), state="deleted")
    preview = _absent_delete_preview(
        running="interface port-channel982\ninterface Ethernet1/46\nswitchport mode trunk\nchannel-group 982 mode active\n",
        pending=_ROUTED_MEMBER_RETURN_PENDING,
    )

    orchestrator._validate_pending_absent_delete(preview, "port-channel982", "FDO11111AAA")


def test_absent_port_channel_replay_refuses_no_switchport_on_an_unproven_member() -> None:
    """`no switchport` is a member command, so it is refused on an interface the running port-channel does not own."""
    orchestrator = _build_orchestrator(ResponseGenerator(iter(())), state="deleted")
    preview = _absent_delete_preview(
        running="interface port-channel982\ninterface Ethernet1/46\nchannel-group 982 mode active\n",
        pending="no interface port-channel982\ninterface ethernet1/46\n  no channel-group 982 force mode active\ninterface ethernet1/47\n  no switchport\n",
    )

    with pytest.raises(RuntimeError, match="unproven member 'ethernet1/47'"):
        orchestrator._validate_pending_absent_delete(preview, "port-channel982", "FDO11111AAA")


@pytest.mark.parametrize(
    ("running_group", "pending_detach", "accepted"),
    [
        ("channel-group 982", "no channel-group 982 force", True),
        ("channel-group 982", "no channel-group 982 force mode on", True),
        ("channel-group 982", "no channel-group 982 force mode active", False),
        ("channel-group 982 mode active", "no channel-group 982 force", False),
        ("channel-group 983", "no channel-group 982 force mode on", False),
    ],
)
def test_absent_port_channel_replay_accepts_only_exact_bare_on_mode_member(running_group: str, pending_detach: str, accepted: bool) -> None:
    """NX-OS static Po running CLI omits mode on, but the detach must prove it."""
    orchestrator = _build_orchestrator(ResponseGenerator(iter(())), state="deleted")
    preview = {
        "configurationDiffs": [
            {
                "interfaceName": "port-channel982",
                "switchId": "FDO11111AAA",
                "combinedConfigs": [
                    {"configType": "running", "config": f"interface port-channel982\ninterface Ethernet1/46\n{running_group}\n"},
                    {"configType": "pending", "config": f"no interface port-channel982\ninterface Ethernet1/46\n{pending_detach}\n"},
                ],
            }
        ]
    }

    if accepted:
        orchestrator._validate_pending_absent_delete(preview, "port-channel982", "FDO11111AAA")
    else:
        with pytest.raises(RuntimeError, match="on-mode detach|unproven member"):
            orchestrator._validate_pending_absent_delete(preview, "port-channel982", "FDO11111AAA")


@pytest.mark.parametrize("network_os_type,expected", [("nx-os", True), ("ios-xe", False), (None, False)])
def test_absent_access_delete_accepts_only_nxos_policyless_discovery_echo(network_os_type, expected) -> None:
    """An NX-OS discovered Po with no owning policy can replay deletion."""

    orchestrator = _build_orchestrator(ResponseGenerator(iter(())), state="deleted")
    record = {
        "interfaceName": "Port-channel982",
        "interfaceType": "portChannel",
        "configData": {"mode": "unknown", "networkOS": {"networkOSType": network_os_type}},
    }
    assert orchestrator._can_replay_absent_delete(record) is expected


def test_port_channel_deploy_results_allow_derived_members_only_via_preview() -> None:
    """Port-channel deploys allow only members proven by the submitted parent."""

    instance = _build_orchestrator(ResponseGenerator(iter(())))
    instance.deploy = True
    instance._prepare_deploy_context(_build_pc_model(ports=["Ethernet1/1", "Ethernet1/2"]), "FDO11111AAA")

    assert instance._allowed_derived_deploy_pairs([("port-channel501", "FDO11111AAA")]) == {
        ("ethernet1/1", "FDO11111AAA"),
        ("ethernet1/2", "FDO11111AAA"),
    }
    assert ("loopback99", "UNRELATED") not in instance._allowed_derived_deploy_pairs([("port-channel501", "FDO11111AAA")])


def test_deferred_port_channel_deploy_retains_exact_member_context() -> None:
    """A workflow stages the parent before it consolidates the deploy."""

    instance = _build_orchestrator(ResponseGenerator(iter(())))
    instance.deploy = False
    instance._prepare_deploy_context(_build_pc_model(ports=["Ethernet1/1"]), "FDO11111AAA")

    assert instance._allowed_derived_deploy_pairs([("port-channel501", "FDO11111AAA")]) == {("ethernet1/1", "FDO11111AAA")}


def test_ios_xe_stage_only_member_removal_skips_read_only_preview(monkeypatch) -> None:
    """A stage-only PUT does not need to discover physical deployment targets."""
    instance = _build_orchestrator(ResponseGenerator(iter(())))
    instance.deploy = False
    instance.workflow_deploy_requested = False
    model = _build_xe_pc_model(ports=[])
    monkeypatch.setattr(instance, "_resolve_switch_id", lambda _ip: "FDO11111AAA")
    monkeypatch.setattr(instance, "_removed_xe_members", lambda *_args: ["GigabitEthernet1/0/1"])
    monkeypatch.setattr(instance, "_prepare_deploy_context", lambda *_args: None)
    monkeypatch.setattr(instance, "_queue_deploy", lambda *_args: None)
    monkeypatch.setattr(instance, "_request", lambda **_kwargs: {"status": "accepted"})
    monkeypatch.setattr(instance, "_preview_and_queue_removed_xe_members", lambda *_args: pytest.fail("staging-only preview"))

    assert instance.update(model) == {"status": "accepted"}


def test_ios_xe_workflow_deploy_preview_failure_preserves_accepted_put_and_reads_back(monkeypatch) -> None:
    """The workflow's overall deploy intent retains preview and failure-only GET."""
    instance = _build_orchestrator(ResponseGenerator(iter(())))
    instance.deploy = False
    instance.workflow_deploy_requested = True
    model = _build_xe_pc_model(ports=[])
    reads = []
    monkeypatch.setattr(instance, "_resolve_switch_id", lambda _ip: "FDO11111AAA")
    monkeypatch.setattr(instance, "_removed_xe_members", lambda *_args: ["GigabitEthernet1/0/1"])
    monkeypatch.setattr(instance, "_prepare_deploy_context", lambda *_args: None)
    monkeypatch.setattr(instance, "_queue_deploy", lambda *_args: None)

    def preview_failure(*_args):
        raise RuntimeError("preview unavailable")

    monkeypatch.setattr(instance, "_preview_and_queue_removed_xe_members", preview_failure)

    def request(**kwargs):
        if kwargs["verb"] == HttpVerbEnum.GET:
            reads.append("exact")
            return {**model.to_payload(), "interfaceName": "Port-channel101", "switchId": "FDO11111AAA"}
        return {"status": "accepted"}

    monkeypatch.setattr(instance, "_request", request)
    with pytest.raises(RuntimeError, match="PUT was accepted; current ND intent was read back"):
        instance.update(model)

    assert reads == ["exact"]
    assert instance._accepted_post_write_model is not None
    assert instance._accepted_post_write_model.get_identifier_value() == model.get_identifier_value()


def test_port_channel_update_accepted_model_survives_deploy_context_failure(monkeypatch) -> None:
    """
    # Summary

    Verify that a port-channel PUT the controller accepted is still recorded as accepted when `_prepare_deploy_context` raises afterwards.

    ## Test

    - `_removed_xe_members` returns no removed members and the PUT returns an accepted response
    - `_prepare_deploy_context` raises `RuntimeError("derived")` after the PUT is accepted
    - `update` raises `RuntimeError("Update failed for ...: derived")`
    - `_accepted_post_write_model` is the proposed model, so the set-point stays immediately after the PUT and before `_prepare_deploy_context`

    ## Classes and Methods

    - PortChannelBaseOrchestrator.update()
    """
    instance = _build_orchestrator(ResponseGenerator(iter(())))
    model = _build_xe_pc_model(ports=[])
    monkeypatch.setattr(instance, "_resolve_switch_id", lambda _ip: "FDO11111AAA")
    monkeypatch.setattr(instance, "_removed_xe_members", lambda *_args: [])

    def deploy_context_failure(*_args):
        raise RuntimeError("derived")

    monkeypatch.setattr(instance, "_prepare_deploy_context", deploy_context_failure)
    monkeypatch.setattr(instance, "_request", lambda **_kwargs: {"status": "accepted"})

    with pytest.raises(RuntimeError, match=r"^Update failed for .*: derived$"):
        instance.update(model)

    assert instance._accepted_post_write_model is model


def test_unchanged_port_channel_with_current_member_previews_removed_member() -> None:
    """A prior staged removal can leave a pending former member beside a retained one."""

    instance = _build_orchestrator(ResponseGenerator(iter(())))
    instance.deploy = True

    instance._prepare_no_diff_deploy_context(_build_pc_model(ports=["Ethernet1/1"]), "FDO11111AAA")

    assert ("port-channel501", "FDO11111AAA") in instance._pending_preview_derived_discovery


def test_port_channel_deploy_context_includes_exact_operational_member_after_staged_removal() -> None:
    """A later deploy can prove a member still on the switch after intent cleared it."""

    instance = _build_orchestrator(ResponseGenerator(iter(())))
    instance.deploy = True
    instance._switch_interfaces_cache["FDO11111AAA"] = {
        "ethernet1/9": {
            "interfaceName": "Ethernet1/9",
            "interfaceType": "ethernet",
            "switchId": "FDO11111AAA",
            "operData": {"portChannelId": 501},
        },
        "ethernet1/10": {
            "interfaceName": "Ethernet1/10",
            "interfaceType": "ethernet",
            "switchId": "FDO11111AAA",
            "operData": {"portChannelId": 999},
        },
        "loopback9": {
            "interfaceName": "loopback9",
            "interfaceType": "loopback",
            "switchId": "FDO11111AAA",
            "operData": {"portChannelId": 501},
        },
    }

    instance._prepare_deploy_context(_build_pc_model(ports=[]), "FDO11111AAA")

    allowed = instance._allowed_derived_deploy_pairs([("port-channel501", "FDO11111AAA")])
    assert ("ethernet1/9", "FDO11111AAA") in allowed
    assert ("ethernet1/10", "FDO11111AAA") not in allowed
    assert ("loopback9", "FDO11111AAA") not in allowed


# =============================================================================
# Test: ClassVar / model_class
# =============================================================================


def test_port_channel_access_orchestrator_00010() -> None:
    """
    # Summary

    Verify `model_class` points to `PortChannelAccessInterfaceModel`.

    ## Test

    - model_class is PortChannelAccessInterfaceModel

    ## Classes and Methods

    - PortChannelAccessInterfaceOrchestrator.model_class
    """
    assert PortChannelAccessInterfaceOrchestrator.model_class is PortChannelAccessInterfaceModel


def test_port_channel_access_orchestrator_00020() -> None:
    """
    # Summary

    Verify bulk-support flags inherited from `PortChannelBaseOrchestrator`.

    ## Test

    - supports_bulk_create is True
    - supports_bulk_delete is True

    ## Classes and Methods

    - PortChannelAccessInterfaceOrchestrator
    """
    assert PortChannelAccessInterfaceOrchestrator.supports_bulk_create is True
    assert PortChannelAccessInterfaceOrchestrator.supports_bulk_delete is True


# =============================================================================
# Test: _managed_policy_types
# =============================================================================


def test_port_channel_access_orchestrator_00100() -> None:
    """
    # Summary

    Verify `_managed_policy_types` covers both the NX-OS `accessPoHost` and the IOS-XE `iosXeAccessPoHost` API values
    (issue #536).

    ## Test

    - Returned set contains exactly "accessPoHost" and "iosXeAccessPoHost"

    ## Classes and Methods

    - PortChannelAccessInterfaceOrchestrator._managed_policy_types()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses)
    assert orchestrator._managed_policy_types() == {"accessPoHost", "iosXeAccessPoHost"}


def test_port_channel_access_orchestrator_00110() -> None:
    """
    # Summary

    Verify `_managed_policy_types` returns a set (supports set membership for `in` checks) containing both the
    NX-OS `accessPoHost` and the IOS-XE `iosXeAccessPoHost` API values.

    ## Test

    - Return type is set
    - Both "accessPoHost" and "iosXeAccessPoHost" are members

    ## Classes and Methods

    - PortChannelAccessInterfaceOrchestrator._managed_policy_types()
    """

    def responses():
        yield {}

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses)
    result = orchestrator._managed_policy_types()
    assert isinstance(result, set)
    assert "accessPoHost" in result
    assert "iosXeAccessPoHost" in result


# =============================================================================
# Test: query_all — happy path with filtering
# =============================================================================


def test_port_channel_access_orchestrator_00400() -> None:
    """
    # Summary

    Verify `query_all` validates the fabric, iterates all switches, filters to interfaceType=="portChannel"
    and policyType=="accessPoHost", and injects `switchIp` onto each kept interface.

    ## Test

    - Fabric summary (validate_prerequisites) returns 200
    - Switches list returns two switches
    - Switch 1 returns: configured accessPoHost portChannel, trunkPoHost portChannel, ethernet trunkHost
    - Switch 2 returns: one configured accessPoHost portChannel
    - Result contains exactly the two accessPoHost port-channels
    - Each has switchIp injected with the fabricManagementIp

    ## Classes and Methods

    - PortChannelAccessInterfaceOrchestrator._managed_policy_types()
    - PortChannelBaseOrchestrator.query_all()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access("test_query_all_happy_path_00400a")
        yield responses_pc_access("test_query_all_happy_path_00400b")
        yield responses_pc_access("test_query_all_happy_path_00400c")
        yield responses_pc_access("test_query_all_happy_path_00400d")

    gen_responses = ResponseGenerator(responses())

    with does_not_raise():
        # state=overridden keeps query_all fabric-wide so this test exercises cross-switch filtering.
        orchestrator = _build_orchestrator(gen_responses, state="overridden")
        result = orchestrator.query_all()

    assert isinstance(result, list)
    assert len(result) == 2

    by_name = {iface["interfaceName"]: iface for iface in result}
    assert set(by_name) == {"port-channel501", "port-channel601"}

    # switchIp is injected by the base query_all
    assert by_name["port-channel501"]["switchIp"] == "192.168.1.1"
    assert by_name["port-channel601"]["switchIp"] == "192.168.1.2"

    # Filtered out: trunkPoHost (port-channel502) and ethernet trunkHost (Ethernet1/1)
    assert "port-channel502" not in by_name
    assert "Ethernet1/1" not in by_name

    # method_name is used for clearer pytest failure messages; keep as a sanity reference
    assert method_name.endswith("00400")


def test_port_channel_access_orchestrator_00405() -> None:
    """
    # Summary

    Verify `query_all` scans every switch for `state: gathered`, returns only accessPoHost port-channels,
    and injects `switchIp` onto each retained interface.

    ## Test

    - Gathered state queries both switches without user configuration
    - Access and trunk port-channels plus a physical ethernet are returned by the controller fixtures
    - Only accessPoHost port-channels are retained
    - Each retained item includes the fabric management IP for its switch

    ## Classes and Methods

    - PortChannelAccessInterfaceOrchestrator._managed_policy_types()
    - PortChannelBaseOrchestrator.query_all()
    """

    def responses():
        yield responses_pc_access("test_query_all_happy_path_00400a")
        yield responses_pc_access("test_query_all_happy_path_00400b")
        yield responses_pc_access("test_query_all_happy_path_00400c")
        yield responses_pc_access("test_query_all_happy_path_00400d")

    gen_responses = ResponseGenerator(responses())

    with does_not_raise():
        orchestrator = _build_orchestrator(gen_responses, state="gathered")
        result = orchestrator.query_all()

    assert isinstance(result, list)
    assert len(result) == 2

    by_name = {iface["interfaceName"]: iface for iface in result}
    assert set(by_name) == {"port-channel501", "port-channel601"}
    assert by_name["port-channel501"]["switchIp"] == "192.168.1.1"
    assert by_name["port-channel601"]["switchIp"] == "192.168.1.2"
    assert "port-channel502" not in by_name
    assert "Ethernet1/1" not in by_name


def test_port_channel_access_orchestrator_00410() -> None:
    """
    # Summary

    Verify `query_all` returns an empty list when no switch reports any accessPoHost port-channel.

    ## Test

    - Switch returns only non-port-channel and non-accessPoHost port-channel interfaces
    - Result is an empty list

    ## Classes and Methods

    - PortChannelAccessInterfaceOrchestrator._managed_policy_types()
    - PortChannelBaseOrchestrator.query_all()
    """

    def responses():
        yield responses_pc_access("test_query_all_no_match_00410a")
        yield responses_pc_access("test_query_all_no_match_00410b")
        yield responses_pc_access("test_query_all_no_match_00410c")

    gen_responses = ResponseGenerator(responses())

    with does_not_raise():
        # state=overridden keeps query_all fabric-wide so every switch is scanned.
        orchestrator = _build_orchestrator(gen_responses, state="overridden")
        result = orchestrator.query_all()

    assert result == []


def test_port_channel_access_orchestrator_00420() -> None:
    """
    # Summary

    Verify `query_all` raises `RuntimeError` when the fabric does not exist.

    ## Test

    - Fabric summary returns 404
    - query_all raises RuntimeError with "Query all failed" (wrapping the inner "Fabric ... not found")

    ## Classes and Methods

    - PortChannelBaseOrchestrator.query_all()
    - FabricContext.validate_for_mutation()
    """

    def responses():
        yield responses_pc_access("test_query_all_fabric_not_found_00420a")

    gen_responses = ResponseGenerator(responses())
    orchestrator = _build_orchestrator(gen_responses, fabric_name="missing_fabric")

    with pytest.raises(RuntimeError, match=r"Query all failed.*missing_fabric"):
        orchestrator.query_all()


def test_port_channel_access_orchestrator_00430() -> None:
    """
    # Summary

    Verify a switch-scoped interface-list 404 fails closed.

    ## Test

    - Switch's interface list returns 404
    - query_all raises instead of assuming a complete empty inventory

    ## Classes and Methods

    - PortChannelBaseOrchestrator.query_all()
    """

    def responses():
        yield responses_pc_access("test_query_all_switch_404_00430a")
        yield responses_pc_access("test_query_all_switch_404_00430b")
        yield responses_pc_access("test_query_all_switch_404_00430c")

    gen_responses = ResponseGenerator(responses())

    orchestrator = _build_orchestrator(gen_responses, state="overridden")
    with pytest.raises(RuntimeError, match=r"Query all failed.*404"):
        orchestrator.query_all()


def test_port_channel_access_orchestrator_00440() -> None:
    """
    # Summary

    Verify `query_all` scopes its per-switch interface-list fan-out to switches named in the user config when
    `state` is not `overridden`, rather than querying every switch in the fabric.

    ## Test

    - Fabric has two switches (192.168.1.1, 192.168.1.2), but config names only 192.168.1.1
    - state is `merged` (non-overridden), so `_switches_to_query` returns only the config switch
    - Only the config switch's interfaces are fetched; the second switch is never queried (the response
      generator yields exactly three responses — summary, switch list, switch-1 interfaces — and would raise
      if a second per-switch GET were issued)
    - Result contains only the accessPoHost port-channel on the config switch

    ## Classes and Methods

    - PortChannelBaseOrchestrator._switches_to_query()
    - PortChannelBaseOrchestrator.query_all()
    """

    def responses():
        yield responses_pc_access("test_query_all_config_scoped_00440a")
        yield responses_pc_access("test_query_all_config_scoped_00440b")
        yield responses_pc_access("test_query_all_config_scoped_00440c")

    gen_responses = ResponseGenerator(responses())

    config = [{"switch_ip": "192.168.1.1", "interface_name": "port-channel501"}]

    with does_not_raise():
        orchestrator = _build_orchestrator(gen_responses, state="merged", config=config)
        result = orchestrator.query_all()

    assert isinstance(result, list)
    assert len(result) == 1
    assert result[0]["interfaceName"] == "port-channel501"
    assert result[0]["switchIp"] == "192.168.1.1"


# =============================================================================
# Test: create
# =============================================================================


def test_port_channel_access_orchestrator_00200() -> None:
    """
    # Summary

    Verify `create` resolves the switch IP, wraps the payload in `{"interfaces": [...]}`, injects `switchId`,
    emits the hardcoded `policyType`, and queues a deploy.

    ## Test

    - First `_resolve_switch_id` triggers a switches-list fetch
    - POST is issued against `/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces`
    - Request body is `{"interfaces": [{...payload..., "switchId": "FDO11111AAA"}]}`
    - Payload carries `policyType: accessPoHost` and omits `switchIp`
    - `_pending_deploys` contains a single `(interface_name, switch_id)` pair

    ## Classes and Methods

    - PortChannelBaseOrchestrator.create()
    - NDBaseInterfaceOrchestrator._resolve_switch_id()
    - NDBaseInterfaceOrchestrator._queue_deploy()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_pc_model()

    with does_not_raise():
        instance.create(model)

    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces"
    assert rest_send.verb == HttpVerbEnum.POST.value
    body = rest_send.committed_payload
    assert isinstance(body, dict)
    assert "interfaces" in body
    assert len(body["interfaces"]) == 1
    payload_item = body["interfaces"][0]
    assert payload_item["interfaceName"] == "port-channel501"
    assert payload_item["interfaceType"] == "portChannel"
    assert payload_item["switchId"] == "FDO11111AAA"
    assert "switchIp" not in payload_item
    assert payload_item["configData"]["networkOS"]["policy"]["policyType"] == "accessPoHost"
    assert instance._pending_deploys == [("port-channel501", "FDO11111AAA")]


def test_port_channel_access_orchestrator_00210() -> None:
    """
    # Summary

    Verify `create` wraps a `_request` failure in `RuntimeError` mentioning the identifier.

    ## Test

    - switches-list returns 200
    - POST returns 500
    - `RuntimeError` matches `Create failed for .*port-channel501`
    - No deploy is queued

    ## Classes and Methods

    - PortChannelBaseOrchestrator.create()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_pc_model()

    match = r"Create failed for .*port-channel501"
    with pytest.raises(RuntimeError, match=match):
        instance.create(model)

    assert instance._pending_deploys == []


def test_port_channel_access_orchestrator_00220() -> None:
    """
    # Summary

    Verify `create` wraps an unknown-switch-IP `RuntimeError` from `_resolve_switch_id`.

    ## Test

    - switches-list returns a different IP than the model's `switch_ip`
    - `create` re-raises as `RuntimeError` matching `Create failed for .*port-channel501.*No switch found with fabricManagementIp '192\\.168\\.99\\.99'`
    - No deploy is queued

    ## Classes and Methods

    - PortChannelBaseOrchestrator.create()
    - NDBaseInterfaceOrchestrator._resolve_switch_id()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_pc_model(switch_ip="192.168.99.99")

    match = r"Create failed for .*port-channel501.*No switch found with fabricManagementIp '192\.168\.99\.99'"
    with pytest.raises(RuntimeError, match=match):
        instance.create(model)

    assert instance._pending_deploys == []


# =============================================================================
# Test: update
# =============================================================================


def test_port_channel_access_orchestrator_00300() -> None:
    """
    # Summary

    Verify `update` issues a PUT against the per-interface URL, injects `switchId` into the payload, and queues a deploy.

    ## Test

    - switches-list fetched on first switch_id resolution
    - PUT is issued against `/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces/port-channel501`
    - `switchId` is present in the payload; `switchIp` is not
    - `_pending_deploys` contains the `(port-channel501, FDO11111AAA)` pair

    ## Classes and Methods

    - PortChannelBaseOrchestrator.update()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_pc_model()

    with does_not_raise():
        instance.update(model)

    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces/port-channel501"
    assert rest_send.verb == HttpVerbEnum.PUT.value
    body = rest_send.committed_payload
    assert isinstance(body, dict)
    assert body["interfaceName"] == "port-channel501"
    assert body["switchId"] == "FDO11111AAA"
    assert "switchIp" not in body
    assert instance._pending_deploys == [("port-channel501", "FDO11111AAA")]


def test_port_channel_access_orchestrator_00310() -> None:
    """
    # Summary

    Verify `update` wraps a `_request` failure in `RuntimeError` mentioning the identifier.

    ## Test

    - PUT returns 500
    - `RuntimeError` matches `Update failed for .*port-channel501`
    - No deploy is queued

    ## Classes and Methods

    - PortChannelBaseOrchestrator.update()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_pc_model()

    match = r"Update failed for .*port-channel501"
    with pytest.raises(RuntimeError, match=match):
        instance.update(model)

    assert instance._pending_deploys == []


# =============================================================================
# Test: delete
# =============================================================================


def test_port_channel_access_orchestrator_00320() -> None:
    """
    # Summary

    Verify `delete` queues a remove + deploy without making any API call beyond the switches-list fetch.

    ## Test

    - Only the switches-list response is consumed (one HTTP call to resolve switch_id)
    - `_pending_removes` contains `(port-channel501, FDO11111AAA)`
    - `_pending_deploys` contains `(port-channel501, FDO11111AAA)`
    - `delete` returns None

    ## Classes and Methods

    - PortChannelBaseOrchestrator.delete()
    - NDBaseInterfaceOrchestrator._queue_remove()
    - NDBaseInterfaceOrchestrator._queue_deploy()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_pc_model(include_config=False)

    with does_not_raise():
        result = instance.delete(model)

    assert result is None
    assert instance._pending_removes == [("port-channel501", "FDO11111AAA")]
    assert instance._pending_deploys == [("port-channel501", "FDO11111AAA")]


def test_port_channel_access_orchestrator_00330() -> None:
    """
    # Summary

    Verify `delete` propagates the raw `RuntimeError` from `_resolve_switch_id` when the IP is unknown.

    Unlike `create`/`update`, `delete` does not wrap exceptions, so the underlying
    `No switch found with fabricManagementIp ...` message surfaces directly.

    ## Test

    - switches-list returns a different IP
    - `RuntimeError` matches `No switch found with fabricManagementIp '192\\.168\\.99\\.99'`
    - No queues are populated

    ## Classes and Methods

    - PortChannelBaseOrchestrator.delete()
    - NDBaseInterfaceOrchestrator._resolve_switch_id()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_pc_model(switch_ip="192.168.99.99", include_config=False)

    match = r"No switch found with fabricManagementIp '192\.168\.99\.99'"
    with pytest.raises(RuntimeError, match=match):
        instance.delete(model)

    assert instance._pending_removes == []
    assert instance._pending_deploys == []


def test_port_channel_access_orchestrator_00340() -> None:
    """
    # Summary

    Verify `delete` of an IOS-XE port-channel queues the switch-canonical spelling `Port-channel<N>` for both the remove and the
    deploy, so the controller generates `no interface Port-channel<N>` (workaround: xe-port-channel-remove-leaves-switch-interface).

    ## Test

    - Model is an `ios-xe` `iosXeAccessPoHost` named `port-channel101` (the lowercase identifier ND echoes)
    - `_pending_removes` contains `(Port-channel101, FDO11111AAA)`
    - `_pending_deploys` contains `(Port-channel101, FDO11111AAA)` (same pair identity as the remove queue, for the finalizer)

    ## Classes and Methods

    - PortChannelBaseOrchestrator.delete()
    - PortChannelBaseOrchestrator._delete_side_name()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_xe_pc_model(interface_name="port-channel101")

    with does_not_raise():
        result = instance.delete(model)

    assert result is None
    assert instance._pending_removes == [("Port-channel101", "FDO11111AAA")]
    assert instance._pending_deploys == [("Port-channel101", "FDO11111AAA")]


# =============================================================================
# Test: create_bulk
# =============================================================================


def test_port_channel_access_orchestrator_00500() -> None:
    """
    # Summary

    Verify `create_bulk` groups interfaces by switch and issues one POST per switch with the per-switch subset
    wrapped in `{"interfaces": [...]}`.

    ## Test

    - Three port-channels across two switches: port-channel501/502 on switch A, port-channel601 on switch B
    - Two POSTs are issued (one per switch)
    - All three pairs are queued in `_pending_deploys`

    ## Classes and Methods

    - PortChannelBaseOrchestrator.create_bulk()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")
        yield responses_pc_access(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    models = [
        _build_pc_model(switch_ip="192.168.1.1", interface_name="port-channel501"),
        _build_pc_model(switch_ip="192.168.1.1", interface_name="port-channel502"),
        _build_pc_model(switch_ip="192.168.1.2", interface_name="port-channel601"),
    ]

    with does_not_raise():
        instance.create_bulk(models)

    assert rest_send.path in (
        "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces",
        "/api/v1/manage/fabrics/fabric_1/switches/FDO22222BBB/interfaces",
    )
    assert rest_send.verb == HttpVerbEnum.POST.value
    assert sorted(instance._pending_deploys) == sorted(
        [
            ("port-channel501", "FDO11111AAA"),
            ("port-channel502", "FDO11111AAA"),
            ("port-channel601", "FDO22222BBB"),
        ]
    )


def test_port_channel_access_orchestrator_00510() -> None:
    """
    # Summary

    Verify `create_bulk` wraps a per-switch `_request` failure in `RuntimeError` matching `Bulk create failed`.

    ## Test

    - switches-list succeeds
    - First per-switch POST succeeds, second returns 500
    - `RuntimeError` matches `Bulk create failed`

    ## Classes and Methods

    - PortChannelBaseOrchestrator.create_bulk()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")
        yield responses_pc_access(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    models = [
        _build_pc_model(switch_ip="192.168.1.1", interface_name="port-channel501"),
        _build_pc_model(switch_ip="192.168.1.2", interface_name="port-channel601"),
    ]

    match = r"Bulk create failed"
    with pytest.raises(RuntimeError, match=match):
        instance.create_bulk(models)


def test_port_channel_access_orchestrator_00520() -> None:
    """
    # Summary

    Verify `create_bulk` works with a single interface on a single switch (degenerate case).

    ## Test

    - One port-channel on switch A
    - One POST is issued
    - `_pending_deploys` contains a single pair

    ## Classes and Methods

    - PortChannelBaseOrchestrator.create_bulk()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    models = [_build_pc_model(interface_name="port-channel501")]

    with does_not_raise():
        instance.create_bulk(models)

    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces"
    assert instance._pending_deploys == [("port-channel501", "FDO11111AAA")]


# =============================================================================
# Test: delete_bulk
# =============================================================================


def test_port_channel_access_orchestrator_00600() -> None:
    """
    # Summary

    Verify `delete_bulk` queues remove + deploy entries for each instance without issuing any API call beyond the
    switches-list fetch.

    ## Test

    - Two port-channels on two switches
    - Only switches-list response is consumed
    - `_pending_removes` and `_pending_deploys` each contain both pairs
    - `delete_bulk` returns None

    ## Classes and Methods

    - PortChannelBaseOrchestrator.delete_bulk()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    models = [
        _build_pc_model(
            switch_ip="192.168.1.1",
            interface_name="port-channel501",
            include_config=False,
        ),
        _build_pc_model(
            switch_ip="192.168.1.2",
            interface_name="port-channel601",
            include_config=False,
        ),
    ]

    with does_not_raise():
        result = instance.delete_bulk(models)

    assert result is None
    expected = [("port-channel501", "FDO11111AAA"), ("port-channel601", "FDO22222BBB")]
    assert sorted(instance._pending_removes) == sorted(expected)
    assert sorted(instance._pending_deploys) == sorted(expected)


def test_port_channel_access_orchestrator_00610() -> None:
    """
    # Summary

    Verify `delete_bulk` canonicalizes only the IOS-XE port-channels: an NX-OS port-channel keeps its lowercase name while an
    `ios-xe` one is queued as `Port-channel<N>` (workaround: xe-port-channel-remove-leaves-switch-interface).

    ## Test

    - NX-OS `port-channel501` on switch A and IOS-XE `port-channel101` on switch B
    - `_pending_removes` and `_pending_deploys` each contain `(port-channel501, FDO11111AAA)` and `(Port-channel101, FDO22222BBB)`

    ## Classes and Methods

    - PortChannelBaseOrchestrator.delete_bulk()
    - PortChannelBaseOrchestrator._delete_side_name()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    models = [
        _build_pc_model(
            switch_ip="192.168.1.1",
            interface_name="port-channel501",
            include_config=False,
        ),
        _build_xe_pc_model(switch_ip="192.168.1.2", interface_name="port-channel101"),
    ]

    with does_not_raise():
        result = instance.delete_bulk(models)

    assert result is None
    expected = [("port-channel501", "FDO11111AAA"), ("Port-channel101", "FDO22222BBB")]
    assert sorted(instance._pending_removes) == sorted(expected)
    assert sorted(instance._pending_deploys) == sorted(expected)


# =============================================================================
# Test: query_one
# =============================================================================


def test_port_channel_access_orchestrator_00700() -> None:
    """
    # Summary

    Verify `query_one` issues a GET against the per-interface URL and returns the DATA dict.

    ## Test

    - switches-list fetched on first switch_id resolution
    - GET hits `/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces/port-channel501`
    - Returned DATA matches the fixture (accessPoHost port-channel)

    ## Classes and Methods

    - PortChannelBaseOrchestrator.query_one()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_pc_model(include_config=False)

    with does_not_raise():
        result = instance.query_one(model)

    assert rest_send.path == "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces/port-channel501"
    assert rest_send.verb == HttpVerbEnum.GET.value
    assert result["interfaceName"] == "port-channel501"
    assert result["interfaceType"] == "portChannel"
    assert result["configData"]["networkOS"]["policy"]["policyType"] == "accessPoHost"


def test_port_channel_access_orchestrator_00710() -> None:
    """
    # Summary

    Verify `query_one` wraps a `_request` failure in `RuntimeError` mentioning the identifier.

    ## Test

    - switches-list succeeds, GET returns 500
    - `RuntimeError` matches `Query failed for .*port-channel501`

    ## Classes and Methods

    - PortChannelBaseOrchestrator.query_one()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_pc_model(include_config=False)

    match = r"Query failed for .*port-channel501"
    with pytest.raises(RuntimeError, match=match):
        instance.query_one(model)


# =============================================================================
# Test: deploy queue de-duplication
# =============================================================================


def test_port_channel_access_orchestrator_00800() -> None:
    """
    # Summary

    Verify that calling `create` twice for the same `(interface_name, switch_id)` does not queue a duplicate deploy entry.

    ## Test

    - Two consecutive `create` calls with identical model
    - Both POSTs succeed (response generator consumes both responses)
    - `_pending_deploys` contains exactly one entry

    ## Classes and Methods

    - PortChannelBaseOrchestrator.create()
    - NDBaseInterfaceOrchestrator._queue_deploy()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")
        yield responses_pc_access(f"{method_name}c")

    gen_responses = ResponseGenerator(responses())
    rest_send = _build_rest_send(gen_responses)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_pc_model()

    with does_not_raise():
        instance.create(model)
        instance.create(model)

    assert instance._pending_deploys == [("port-channel501", "FDO11111AAA")]


# =============================================================================
# Test: preflight -- member-already-in-use (issue #369)
#
# Shared inventory for switch FDO11111AAA (see fixture TEST_NOTES): port-channel501 (accessPoHost) owns
# Ethernet1/1, port-channel502 (trunkPoHost) owns Ethernet1/3, port-channel500 (vpcPeerlinkPo, a type this
# orchestrator does NOT manage) owns Ethernet1/2, Ethernet1/35 is a free trunkHost, and Ethernet1/36 carries
# an accessPoMember policy type with no owning port-channel record. Every operData.portChannelId is -1
# (owners are intent-only), which is exactly why membership must be read from intent rather than operData.
# =============================================================================


def _preflight_orchestrator(method_name: str, check_mode: bool = False) -> PortChannelAccessInterfaceOrchestrator:
    """Build an orchestrator with safety inventory before the capability response."""

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")
        yield responses_pc_access("test_port_channel_access_orchestrator_capable_switches_shared")

    rest_send = _build_rest_send(ResponseGenerator(responses()), state="merged", check_mode=check_mode)
    return PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)


def test_port_channel_access_orchestrator_00900() -> None:
    """
    # Summary

    Verify `preflight` passes when every proposed member is free (case (a) in issue #369).

    ## Test

    - Proposed port-channel701 claims Ethernet1/35, whose intent policyType is trunkHost and which no port-channel record lists
    - `preflight` does not raise

    ## Classes and Methods

    - PortChannelBaseOrchestrator.preflight()
    - PortChannelBaseOrchestrator._validate_members_available()
    """
    method_name = inspect.stack()[0][3]
    instance = _preflight_orchestrator(method_name)
    model = _build_pc_model(interface_name="port-channel701", ports=["Ethernet1/35"])

    with does_not_raise():
        instance.preflight([model])


def test_port_channel_access_orchestrator_00910() -> None:
    """
    # Summary

    Verify `preflight` rejects members owned by a different port-channel, naming each member and its current owner,
    and aggregates every offender into one message (case (b) in issue #369).

    ## Test

    - Proposed port-channel702 claims Ethernet1/1 (owned by port-channel501/accessPoHost) and Ethernet1/3 (owned by port-channel502/trunkPoHost)
    - `preflight` raises RuntimeError naming both members and both owners

    ## Classes and Methods

    - PortChannelBaseOrchestrator.preflight()
    - PortChannelBaseOrchestrator._validate_members_available()
    """
    method_name = inspect.stack()[0][3]
    instance = _preflight_orchestrator(method_name)
    model = _build_pc_model(interface_name="port-channel702", ports=["Ethernet1/1", "Ethernet1/3"])

    with pytest.raises(RuntimeError) as exc_info:
        instance.preflight([model])

    message = str(exc_info.value)
    assert "port-channel702" in message
    assert "Ethernet1/1" in message and "port-channel501" in message
    assert "Ethernet1/3" in message and "port-channel502" in message
    assert "192.168.1.1" in message


def test_port_channel_access_orchestrator_00920() -> None:
    """
    # Summary

    Verify `preflight` reads membership from the unfiltered inventory: a member owned by a port-channel of a policy type this
    orchestrator does not manage (vpcPeerlinkPo) is still a conflict (case (c) in issue #369).

    ## Test

    - Proposed port-channel702 claims Ethernet1/2 (owned by port-channel500/vpcPeerlinkPo, which query_all would filter out)
    - `preflight` raises RuntimeError naming Ethernet1/2 and port-channel500

    ## Classes and Methods

    - PortChannelBaseOrchestrator.preflight()
    - PortChannelBaseOrchestrator._validate_members_available()
    """
    method_name = inspect.stack()[0][3]
    instance = _preflight_orchestrator(method_name)
    model = _build_pc_model(interface_name="port-channel702", ports=["Ethernet1/2"])

    with pytest.raises(RuntimeError, match=r"Ethernet1/2.*port-channel500"):
        instance.preflight([model])


def test_port_channel_access_orchestrator_00930() -> None:
    """
    # Summary

    Verify `preflight` allows a member already owned by the port-channel under management, so an idempotent re-apply of
    `merged` passes (case (d) in issue #369). Member names are compared case-insensitively.

    ## Test

    - Proposed port-channel501 claims ethernet1/1, which port-channel501 already owns in intent
    - `preflight` does not raise

    ## Classes and Methods

    - PortChannelBaseOrchestrator.preflight()
    - PortChannelBaseOrchestrator._validate_members_available()
    """
    method_name = inspect.stack()[0][3]
    instance = _preflight_orchestrator(method_name)
    model = _build_pc_model(interface_name="port-channel501", ports=["ethernet1/1"])

    with does_not_raise():
        instance.preflight([model])


def test_port_channel_access_orchestrator_00940() -> None:
    """
    # Summary

    Verify `preflight` hard-fails on a member conflict even in check mode (case (e) in issue #369). Unlike the capability
    preflight, which downgrades to a warning in check mode, membership comes from the standard interfaces GET.

    ## Test

    - rest_send.check_mode is True
    - Proposed port-channel702 claims Ethernet1/1 (owned by port-channel501)
    - `preflight` raises RuntimeError

    ## Classes and Methods

    - PortChannelBaseOrchestrator.preflight()
    - PortChannelBaseOrchestrator._validate_members_available()
    """
    method_name = inspect.stack()[0][3]
    instance = _preflight_orchestrator(method_name, check_mode=True)
    assert instance.rest_send.check_mode is True
    model = _build_pc_model(interface_name="port-channel702", ports=["Ethernet1/1"])

    with pytest.raises(RuntimeError, match=r"Ethernet1/1.*port-channel501"):
        instance.preflight([model])


def test_port_channel_access_orchestrator_00950() -> None:
    """
    # Summary

    Verify `preflight` rejects two proposed port-channels on the same switch that both claim the same free member. ND would
    accept the first create and reject the second with the same opaque 500, so the conflict is caught before any write.

    ## Test

    - Proposed port-channel701 and port-channel702 both claim Ethernet1/35 (free in ND)
    - `preflight` raises RuntimeError naming Ethernet1/35 and both port-channels

    ## Classes and Methods

    - PortChannelBaseOrchestrator.preflight()
    - PortChannelBaseOrchestrator._validate_members_available()
    """
    method_name = inspect.stack()[0][3]
    instance = _preflight_orchestrator(method_name)
    first = _build_pc_model(interface_name="port-channel701", ports=["Ethernet1/35"])
    second = _build_pc_model(interface_name="port-channel702", ports=["Ethernet1/35"])

    with pytest.raises(RuntimeError) as exc_info:
        instance.preflight([first, second])

    message = str(exc_info.value)
    assert "Ethernet1/35" in message
    assert "port-channel701" in message and "port-channel702" in message


def test_port_channel_access_orchestrator_00960() -> None:
    """
    # Summary

    Verify `preflight` issues no additional inventory request after `query_all` has already fetched the switch's interfaces: both
    read the shared `_switch_interfaces` cache (CLAUDE.md performance rule -- fetch each resource at most once per run). The only
    request `preflight` adds is the capability query, which reads no inventory.

    ## Test

    - `query_all` (state merged, config scoped to 192.168.1.1) consumes summary (a), switches (b), interfaces (c)
    - Only the `capableSwitches` response remains queued
    - `preflight` consumes that capability response for a free member but issues no extra inventory GET
    - The shared `InterfaceStateSnapshot` holds the unfiltered inventory for FDO11111AAA

    ## Classes and Methods

    - PortChannelBaseOrchestrator.query_all()
    - PortChannelBaseOrchestrator.preflight()
    - NDBaseInterfaceOrchestrator._switch_interfaces()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")
        yield responses_pc_access(f"{method_name}c")
        yield responses_pc_access("test_port_channel_access_orchestrator_capable_switches_shared")

    config = [{"switch_ip": "192.168.1.1", "interface_name": "port-channel701"}]
    instance = _build_orchestrator(ResponseGenerator(responses()), state="merged", config=config)

    with does_not_raise():
        result = instance.query_all()
        instance.preflight([_build_pc_model(interface_name="port-channel701", ports=["Ethernet1/35"])])

    # query_all still returns only the managed accessPoHost port-channels...
    assert [iface["interfaceName"] for iface in result] == ["port-channel501"]
    # ...while the cache retains the unfiltered inventory the preflight reads.
    cached = instance.state_snapshot.interfaces_by_switch
    assert set(cached) == {"FDO11111AAA"}
    assert "ethernet1/2" in cached["FDO11111AAA"]
    assert "port-channel500" in cached["FDO11111AAA"]


def test_port_channel_access_orchestrator_00970() -> None:
    """
    # Summary

    Verify `preflight` rejects a member whose intent policyType ends in `Member` even when no port-channel record on the
    switch lists it, reporting the owner as unknown rather than treating the member as free.

    ## Test

    - Proposed port-channel702 claims Ethernet1/36 (policyType accessPoMember, listed by no port-channel record)
    - `preflight` raises RuntimeError naming Ethernet1/36 and its accessPoMember policy type

    ## Classes and Methods

    - PortChannelBaseOrchestrator.preflight()
    - PortChannelBaseOrchestrator._validate_members_available()
    """
    method_name = inspect.stack()[0][3]
    instance = _preflight_orchestrator(method_name)
    model = _build_pc_model(interface_name="port-channel702", ports=["Ethernet1/36"])

    with pytest.raises(RuntimeError, match=r"Ethernet1/36.*accessPoMember"):
        instance.preflight([model])


def test_port_channel_access_preflight_rejects_protected_member_policy(
    monkeypatch,
) -> None:
    """A protected member policy without a suffix-based name is still owned."""

    inventory = {
        "ethernet1/40": {
            "interfaceName": "Ethernet1/40",
            "interfaceType": "ethernet",
            "switchId": "FDO11111AAA",
            "configData": {"networkOS": {"policy": {"policyType": "l3PoMemberInternal"}}},
        }
    }
    instance = _build_orchestrator(ResponseGenerator(iter(())))
    monkeypatch.setattr(instance, "_resolve_switch_id", lambda switch_ip: "FDO11111AAA")
    monkeypatch.setattr(instance, "_switch_interfaces", lambda switch_id: inventory)
    proposed = _build_pc_model(interface_name="port-channel702", ports=["Ethernet1/40"])

    with pytest.raises(
        RuntimeError,
        match=r"Ethernet1/40.*unknown parent.*l3PoMemberInternal",
    ):
        instance._validate_members_available([proposed])


def test_port_channel_access_preflight_rejects_vpc_parent_list_claim(
    monkeypatch,
) -> None:
    """A vPC parent list remains ownership evidence while the ethernet looks host-shaped."""

    def vpc_record(switch_id: str, peer_switch_id: str) -> dict:
        return {
            "interfaceName": "vpc501",
            "interfaceType": "vpc",
            "switchId": switch_id,
            "configData": {
                "mode": "access",
                "networkOS": {
                    "networkOSType": "nx-os",
                    "policy": {
                        "policyType": "accessVpcHost",
                        "peerSwitchId": peer_switch_id,
                        "peer1PortChannelId": 501,
                        "peer1MemberPorts": ["Ethernet1/41"],
                        "peer2PortChannelId": 501,
                        "peer2MemberPorts": ["Ethernet1/42"],
                    },
                },
            },
        }

    inventories = {
        "FDO11111AAA": {
            "vpc501": vpc_record("FDO11111AAA", "FDO22222BBB"),
            "ethernet1/41": {
                "interfaceName": "Ethernet1/41",
                "interfaceType": "ethernet",
                "switchId": "FDO11111AAA",
                "configData": {"networkOS": {"policy": {"policyType": "accessHost"}}},
            },
        },
        "FDO22222BBB": {
            "vpc501": vpc_record("FDO22222BBB", "FDO11111AAA"),
            "ethernet1/42": {
                "interfaceName": "Ethernet1/42",
                "interfaceType": "ethernet",
                "switchId": "FDO22222BBB",
                "configData": {"networkOS": {"policy": {"policyType": "accessHost"}}},
            },
        },
    }
    instance = _build_orchestrator(ResponseGenerator(iter(())))
    monkeypatch.setattr(instance, "_resolve_switch_id", lambda switch_ip: "FDO11111AAA")
    monkeypatch.setattr(instance, "_switch_interfaces", lambda switch_id: inventories[switch_id])
    proposed = _build_pc_model(interface_name="port-channel702", ports=["Ethernet1/41"])

    with pytest.raises(RuntimeError, match=r"Ethernet1/41.*current owner=vpc501"):
        instance._validate_members_available([proposed])


def test_port_channel_access_preflight_orients_missing_vpc_peer_echo(
    monkeypatch,
) -> None:
    """Authoritative pair identity keeps a remote-only vPC member from becoming a local claim."""

    local_parent = {
        "interfaceName": "vpc501",
        "interfaceType": "vpc",
        "switchId": "FDO11111AAA",
        "configData": {
            "mode": "access",
            "networkOS": {
                "networkOSType": "nx-os",
                "policy": {
                    "policyType": "accessVpcHost",
                    "peer1PortChannelId": 501,
                    "peer1MemberPorts": [],
                    "peer2PortChannelId": 501,
                    "peer2MemberPorts": ["Ethernet1/42"],
                },
            },
        },
    }
    peer_parent = {
        **local_parent,
        "switchId": "FDO22222BBB",
    }
    inventories = {
        "FDO11111AAA": {
            "vpc501": local_parent,
            "ethernet1/42": {
                "interfaceName": "Ethernet1/42",
                "interfaceType": "ethernet",
                "switchId": "FDO11111AAA",
                "configData": {"networkOS": {"policy": {"policyType": "accessHost"}}},
            },
        },
        "FDO22222BBB": {
            "vpc501": peer_parent,
            "ethernet1/42": {
                "interfaceName": "Ethernet1/42",
                "interfaceType": "ethernet",
                "switchId": "FDO22222BBB",
                "configData": {
                    "mode": "access",
                    "networkOS": {
                        "policy": {
                            "policyType": "accessVpcPoMember",
                            "primaryInterface": "vpc501",
                        }
                    },
                },
            },
        },
    }
    instance = _build_orchestrator(ResponseGenerator(iter(())))
    switch_reads: list[str] = []
    peer_resolutions: list[str] = []

    def switch_interfaces(switch_id: str):
        switch_reads.append(switch_id)
        return inventories[switch_id]

    def resolve_peer(switch_id: str) -> str:
        peer_resolutions.append(switch_id)
        return "FDO22222BBB"

    monkeypatch.setattr(instance, "_resolve_switch_id", lambda switch_ip: "FDO11111AAA")
    monkeypatch.setattr(instance, "_switch_interfaces", switch_interfaces)
    monkeypatch.setattr(instance, "_resolve_membership_peer_switch_id", resolve_peer)
    proposed = _build_pc_model(interface_name="port-channel702", ports=["Ethernet1/42"])

    instance._validate_members_available([proposed, proposed])

    assert peer_resolutions == ["FDO11111AAA"]
    assert switch_reads == ["FDO11111AAA", "FDO22222BBB"]
    assert instance._member_owners("FDO11111AAA").get("ethernet1/42") is None


def test_port_channel_access_membership_peer_resolution_is_reciprocal_and_cached() -> None:
    """Missing interface echoes fall back to two authoritative vpcPair reads once per pair."""

    def pair_response(switch_id: str, peer_switch_id: str) -> dict:
        return {
            "RETURN_CODE": 200,
            "METHOD": "GET",
            "REQUEST_PATH": f"/api/v1/manage/fabrics/fabric_1/switches/{switch_id}/vpcPair",
            "MESSAGE": "OK",
            "DATA": {"switchId": switch_id, "peerSwitchId": peer_switch_id},
        }

    def responses():
        yield pair_response("FDO11111AAA", "FDO22222BBB")
        yield pair_response("FDO22222BBB", "FDO11111AAA")

    instance = _build_orchestrator(ResponseGenerator(responses()))

    assert instance._resolve_membership_peer_switch_id("FDO11111AAA") == "FDO22222BBB"
    assert instance._resolve_membership_peer_switch_id("FDO22222BBB") == "FDO11111AAA"
    assert instance.rest_send.response_count == 2


# =============================================================================
# Test: create_bulk -- grouped by (switch, policyType) (issue #409); IOS-XE managed types (issue #536)
# =============================================================================


def test_port_channel_access_orchestrator_01000() -> None:
    """
    # Summary

    Verify `_managed_policy_types` now covers both the NX-OS and the IOS-XE access port-channel types.

    ## Test

    - Returns exactly `{"accessPoHost", "iosXeAccessPoHost"}`

    ## Classes and Methods

    - PortChannelAccessInterfaceOrchestrator._managed_policy_types()
    """
    orchestrator = _build_orchestrator(ResponseGenerator(iter(())))
    assert orchestrator._managed_policy_types() == {"accessPoHost", "iosXeAccessPoHost"}


def test_port_channel_access_orchestrator_01010() -> None:
    """
    # Summary

    Verify `create_bulk` groups by `(switch, policyType)` (issue #409): an NX-OS and an IOS-XE port-channel on the same switch produce two
    POSTs, the IOS-XE body carries `Port-channel101`, and both interfaces are deploy-queued under their lowercase names.

    ## Test

    - Responses: switches list, POST (NX group), POST (XE group)
    - `len(rest_send.responses) == 3`
    - Last committed body is the XE group with `interfaceName == "Port-channel101"` and `policyType == "iosXeAccessPoHost"`
    - `_pending_deploys == [("port-channel501", sw), ("port-channel101", sw)]`

    ## Classes and Methods

    - PortChannelBaseOrchestrator.create_bulk()
    - NDBaseInterfaceOrchestrator.bulk_create_groups()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")
        yield responses_pc_access(f"{method_name}c")

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    with does_not_raise():
        instance.create_bulk([_build_pc_model(), _build_xe_pc_model()])
    assert len(rest_send.responses) == 3
    body = rest_send.committed_payload
    assert [item["interfaceName"] for item in body["interfaces"]] == ["Port-channel101"]
    assert body["interfaces"][0]["configData"]["networkOS"]["policy"]["policyType"] == "iosXeAccessPoHost"
    assert instance._pending_deploys == [
        ("port-channel501", "FDO11111AAA"),
        ("port-channel101", "FDO11111AAA"),
    ]


def test_port_channel_access_orchestrator_01020() -> None:
    """
    # Summary

    Verify a failing second group leaves the first group's deploys queued (partial-success bookkeeping) and raises `Bulk create failed`.

    ## Test

    - Responses: switches list, POST 207 success (NX group), POST 500 (XE group)
    - `RuntimeError` matches `Bulk create failed`
    - `_pending_deploys == [("port-channel501", sw)]` only

    ## Classes and Methods

    - PortChannelBaseOrchestrator.create_bulk()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")
        yield responses_pc_access(f"{method_name}c")

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    with pytest.raises(RuntimeError, match=r"Bulk create failed"):
        instance.create_bulk([_build_pc_model(), _build_xe_pc_model()])
    assert instance._pending_deploys == [("port-channel501", "FDO11111AAA")]


def test_port_channel_access_orchestrator_01030() -> None:
    """
    # Summary

    Verify a mixed HTTP 207 inside one `(switch, policyType)` group still deploy-queues the item the controller accepted (PR #570
    review): the accepted sibling's intent IS on the controller, so the failure-path finalizer must ship it. ND echoes the canonical
    `Port-channel101` against the module's lowercase identifier, and the queued pair keeps the lowercase identifier.

    ## Test

    - Responses: switches list, POST 207 (`Port-channel101` `success`, `Port-channel102` `failed`)
    - Both items are `iosXeAccessPoHost`, so they share one POST
    - `RuntimeError` matches `Bulk create failed` and names the accepted item
    - `_pending_deploys == [("port-channel101", sw)]` only

    ## Classes and Methods

    - PortChannelBaseOrchestrator.create_bulk()
    - NDBaseInterfaceOrchestrator._post_bulk_create_group()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    models = [
        _build_xe_pc_model(interface_name="port-channel101", ports=["GigabitEthernet1/0/2"]),
        _build_xe_pc_model(interface_name="port-channel102", ports=["GigabitEthernet1/0/3"]),
    ]
    with pytest.raises(
        RuntimeError,
        match=r"Bulk create failed.*accepted \['port-channel101'\] from the same request",
    ):
        instance.create_bulk(models)
    assert len(rest_send.responses) == 2
    assert instance._pending_deploys == [("port-channel101", "FDO11111AAA")]


# =============================================================================
# Test: preflight -- IOS-XE member-mode mismatch (issues #536/#537)
#
# Shared inventory for switch FDO11111AAA (see the 01100b fixture TEST_NOTES): GigabitEthernet1/0/2 is an
# iosXeTrunkHost, GigabitEthernet1/0/3 is a free iosXeAccess, GigabitEthernet1/0/4 is an iosXeAccessPoMember
# already owned by port-channel101, GigabitEthernet1/0/5 is an iosXeAccessPoMember owned by port-channel102,
# and Ethernet1/1 is an unrelated NX-OS trunkHost. GigabitEthernet1/0/9 does not exist on the switch.
# =============================================================================


@pytest.mark.parametrize(
    "ports, match",
    [
        (
            ["GigabitEthernet1/0/2"],
            r"member=GigabitEthernet1/0/2, current policy=iosXeTrunkHost, required=iosXeAccess.*nd_interface_ethernet_access",
        ),
        (
            ["GigabitEthernet1/0/9"],
            r"member=GigabitEthernet1/0/9, current policy=absent from the switch inventory",
        ),
    ],
)
def test_port_channel_access_orchestrator_01100(ports, match) -> None:
    """
    # Summary

    Verify the IOS-XE member-mode preflight refuses an `iosXeAccessPoHost` whose member is a trunk host or absent from the inventory,
    before any write and in check mode.

    # workaround: xe-port-channel-member-mode-mismatch

    ## Test

    - Responses: switches list, interfaces list for the switch
    - `preflight` raises `RuntimeError` matching `match`; no POST was sent (`len(rest_send.responses) == 2`)

    ## Classes and Methods

    - PortChannelBaseOrchestrator._validate_xe_member_modes()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")
        yield responses_pc_access("test_port_channel_access_orchestrator_capable_switches_shared")

    rest_send = _build_rest_send(ResponseGenerator(responses()), check_mode=True)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    with pytest.raises(RuntimeError, match=match):
        instance.preflight([_build_xe_pc_model(ports=ports)])
    assert len(rest_send.responses) == 2


def test_port_channel_access_orchestrator_01110() -> None:
    """
    # Summary

    Verify the preflight accepts a fresh `iosXeAccess` member and an `iosXeAccessPoMember` already owned by the same port-channel
    (idempotent re-apply), and skips NX-OS models entirely.

    ## Test

    - `port-channel101` with members Gi1/0/3 (iosXeAccess) and Gi1/0/4 (member of Port-channel101) passes
    - An NX-OS model naming Ethernet1/1 passes without consulting member policy types

    ## Classes and Methods

    - PortChannelBaseOrchestrator._validate_xe_member_modes()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")
        yield responses_pc_access("test_port_channel_access_orchestrator_capable_switches_shared")

    instance = PortChannelAccessInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    with does_not_raise():
        instance.preflight(
            [
                _build_xe_pc_model(ports=["GigabitEthernet1/0/3", "GigabitEthernet1/0/4"]),
                _build_pc_model(ports=["Ethernet1/1"]),
            ]
        )


def test_port_channel_access_orchestrator_01120() -> None:
    """
    # Summary

    Verify a member owned by ANOTHER port-channel is reported by the existing member-availability preflight first (its message names the
    current owner), so the mode preflight never masks the ownership conflict.

    ## Test

    - `port-channel101` naming Gi1/0/5 (member of port-channel102) raises `already in use ... current owner=port-channel102`

    ## Classes and Methods

    - PortChannelBaseOrchestrator._validate_members_available()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")
        yield responses_pc_access("test_port_channel_access_orchestrator_capable_switches_shared")

    instance = PortChannelAccessInterfaceOrchestrator(rest_send=_build_rest_send(ResponseGenerator(responses())))
    with pytest.raises(RuntimeError, match=r"already in use.*current owner=port-channel102"):
        instance.preflight([_build_xe_pc_model(ports=["GigabitEthernet1/0/5"])])


# =============================================================================
# Test: query_all -- policy-less rediscovered IOS-XE port-channels (PR #570 review)
#
# Shared inventory shape for switch FDO11111AAA (see the 01200c fixture TEST_NOTES): port-channel101 is a managed
# iosXeAccessPoHost; Port-channel111 and Port-channel113 are rediscovered records with no `policy` key; Port-channel112
# carries an explicit `policy: null`; port-channel900 carries `configData: null`.
# =============================================================================


def _query_all_policy_less(method_name: str, state: str, config: list[dict]) -> tuple[PortChannelAccessInterfaceOrchestrator, list[dict]]:
    """Run `query_all` against the three-response policy-less inventory; return the orchestrator and the records it kept."""

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}b")
        yield responses_pc_access(f"{method_name}c")

    rest_send = _build_rest_send(ResponseGenerator(responses()), state=state, config=config)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    with does_not_raise():
        result = instance.query_all()
    return instance, result


def _query_all_names(method_name: str, state: str, config: list[dict]) -> list[str]:
    """Return the interface names `query_all` kept from the policy-less inventory."""
    return [iface["interfaceName"] for iface in _query_all_policy_less(method_name, state, config)[1]]


def test_port_channel_access_orchestrator_01200() -> None:
    """
    # Summary

    Verify an explicit `state: deleted` sees the policy-less IOS-XE port-channels it names, so the rediscovered orphan of an early
    removal can reach the canonical remove, and that an explicit `policy: null` or `configData: null` no longer raises.

    ## Test

    - `state: deleted` naming port-channel111 (record has no `policy` key) and port-channel112 (record has `policy: null`)
    - `query_all` returns the managed port-channel101 plus Port-channel111 and Port-channel112
    - Port-channel113 (policy-less, not named) and port-channel900 (`configData: null`) are left out

    ## Classes and Methods

    - PortChannelBaseOrchestrator.query_all()
    """
    config = [{"switch_ip": "192.168.1.1", "interface_name": name} for name in ("port-channel111", "Port-Channel112")]
    names = _query_all_names(inspect.stack()[0][3], "deleted", config)
    assert names == ["port-channel101", "Port-channel111", "Port-channel112"]


def test_port_channel_access_orchestrator_01210() -> None:
    """
    # Summary

    Verify `state: overridden` never sees a policy-less record: the module cannot prove it owns an interface with no policy, so a
    fabric-wide override must not delete it.

    ## Test

    - `state: overridden` with a config naming only port-channel101
    - `query_all` returns port-channel101 only

    ## Classes and Methods

    - PortChannelBaseOrchestrator.query_all()
    """
    config = [{"switch_ip": "192.168.1.1", "interface_name": "port-channel101"}]
    assert _query_all_names(inspect.stack()[0][3], "overridden", config) == ["port-channel101"]


def test_port_channel_access_orchestrator_01220() -> None:
    """
    # Summary

    Verify only `state: deleted` sees a named policy-less record: under `state: merged` it stays filtered, so the create path is
    unchanged.

    ## Test

    - `state: merged` naming port-channel111
    - `query_all` returns port-channel101 only

    ## Classes and Methods

    - PortChannelBaseOrchestrator.query_all()
    """
    config = [{"switch_ip": "192.168.1.1", "interface_name": "port-channel111"}]
    assert _query_all_names(inspect.stack()[0][3], "merged", config) == ["port-channel101"]


def test_port_channel_access_orchestrator_01230() -> None:
    """
    # Summary

    Verify the policy-less rediscovered IOS-XE record `query_all` keeps for an explicit delete parses into the model, that deleting
    it queues the switch-canonical name on both delete-side queues, and that the shared inventory cache is left untouched.

    ## Test

    - `state: deleted` naming port-channel111; `query_all` keeps the record for `Port-channel111`
    - `from_response` succeeds although the wire record carries `mode: unknown`; the identifier is the lowercase `port-channel111`
    - `delete` queues `("Port-channel111", sw)` for remove and deploy
    - The cached inventory record still carries `mode: unknown`

    ## Classes and Methods

    - PortChannelBaseOrchestrator.query_all()
    - PortChannelAccessInterfaceModel.from_response()
    - PortChannelBaseOrchestrator.delete()
    """
    config = [{"switch_ip": "192.168.1.1", "interface_name": "port-channel111"}]
    instance, result = _query_all_policy_less(inspect.stack()[0][3], "deleted", config)
    record = next(iface for iface in result if iface["interfaceName"] == "Port-channel111")

    with does_not_raise():
        model = PortChannelAccessInterfaceModel.from_response(record)
        instance.delete(model)

    assert model.interface_name == "port-channel111"
    assert instance._pending_removes == [("Port-channel111", "FDO11111AAA")]
    assert instance._pending_deploys == [("Port-channel111", "FDO11111AAA")]
    cached = next(iface for iface in instance._switch_interfaces("FDO11111AAA").values() if iface["interfaceName"] == "Port-channel111")
    assert cached["configData"]["mode"] == "unknown"


# =============================================================================
# Test: IOS-XE removal requires discovery (PR #570 review)
#
# Shared inventory shape for switch FDO11111AAA: port-channel101 is a discovered iosXeAccessPoHost (`operationalStatus: up`) and
# port-channel102 is not discovered yet (`operationalStatus: unknown`).
# =============================================================================


def _xe_existing_model(interface_name: str, ports: list[str]) -> PortChannelAccessInterfaceModel:
    """Build the existing-side model the state machine hands to `preflight_delete` for an IOS-XE access port-channel."""
    return _build_xe_pc_model(interface_name=interface_name, ports=ports)


def _guard_orchestrator(
    method_name: str,
    keys: str,
    state: str,
    config: list[dict],
    check_mode: bool = False,
) -> PortChannelAccessInterfaceOrchestrator:
    """Build an orchestrator fed the `<method_name><key>` fixtures in order."""

    def responses():
        for key in keys:
            yield responses_pc_access("test_port_channel_access_orchestrator_capable_switches_shared" if key == "+" else f"{method_name}{key}")

    rest_send = _build_rest_send(
        ResponseGenerator(responses()),
        state=state,
        config=config,
        check_mode=check_mode,
    )
    return PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)


@pytest.mark.parametrize("check_mode", [False, True], ids=["normal", "check_mode"])
def test_port_channel_access_orchestrator_01300(check_mode: bool) -> None:
    """
    # Summary

    Verify `state: deleted` refuses to remove an IOS-XE port-channel that is deployed but not yet discovered, before anything is
    queued, in check mode too: ND would drop the intent and leave `interface Port-channel102` on the switch.

    ## Test

    - Responses: switches list, inventory (port-channel102 `unknown`), deployment history holding port-channel102's create push
    - `preflight_delete` raises `RuntimeError` naming port-channel102
    - `_pending_removes` and `_pending_deploys` stay empty

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight_delete()
    - NDBaseInterfaceOrchestrator._check_xe_removal_discovered()
    """
    config = [{"switch_ip": "192.168.1.1", "interface_name": "port-channel102"}]
    instance = _guard_orchestrator(
        "test_port_channel_access_orchestrator_01300",
        "abc",
        "deleted",
        config,
        check_mode=check_mode,
    )

    with pytest.raises(
        RuntimeError,
        match=r"Cannot remove IOS-XE interface.*port-channel102.*operationalStatus=unknown",
    ):
        instance.preflight_delete([_xe_existing_model("port-channel102", ["GigabitEthernet1/0/3"])])

    assert instance._pending_removes == []
    assert instance._pending_deploys == []


def test_port_channel_access_orchestrator_01310() -> None:
    """
    # Summary

    Verify `state: deleted` still removes staged intent: an undiscovered IOS-XE port-channel with no configuration push in its
    deployment history was never deployed, and a discovered one needs no history lookup at all.

    ## Test

    - Responses: switches list, inventory, empty deployment history for port-channel102
    - `preflight_delete` for port-channel101 (`up`) and port-channel102 (`unknown`, staged) does not raise
    - Exactly three requests: one history GET for the undiscovered candidate

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight_delete()
    - NDBaseInterfaceOrchestrator._check_xe_removal_discovered()
    """
    config = [{"switch_ip": "192.168.1.1", "interface_name": name} for name in ("port-channel101", "port-channel102")]
    instance = _guard_orchestrator(inspect.stack()[0][3], "abc", "deleted", config)
    models = [
        _xe_existing_model("port-channel101", ["GigabitEthernet1/0/2"]),
        _xe_existing_model("port-channel102", ["GigabitEthernet1/0/3"]),
    ]

    with does_not_raise():
        instance.preflight_delete(models)

    assert len(instance.rest_send.responses) == 3


def test_port_channel_access_orchestrator_01320() -> None:
    """
    # Summary

    Verify `state: overridden` applies the same prerequisite to the port-channels it would remove (the managed ones the config does
    not name), before any create or update is sent.

    ## Test

    - Proposed config names only port-channel101, so the fabric-wide override would remove port-channel102 (`unknown`)
    - Responses: switches list, inventory, capableSwitches, fabric summary, deployment history holding port-channel102's create push
    - `preflight` raises `RuntimeError` naming port-channel102

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight()
    - NDBaseInterfaceOrchestrator._check_xe_removal_discovered()
    """
    config = [{"switch_ip": "192.168.1.1", "interface_name": "port-channel101"}]
    instance = _guard_orchestrator(inspect.stack()[0][3], "ac+bd", "overridden", config)

    with pytest.raises(RuntimeError, match=r"Cannot remove IOS-XE interface.*port-channel102"):
        instance.preflight([_xe_existing_model("port-channel101", ["GigabitEthernet1/0/2"])])

    assert len(instance.rest_send.responses) == 5


# =============================================================================
# Test: capability preflight opt-in (PR #570 review)
# =============================================================================


def test_port_channel_access_orchestrator_01390() -> None:
    """
    # Summary

    Verify the orchestrator opts in to the shared capability preflight as `portChannel` / `access`.

    ## Test

    - `interface_type == "portChannel"` and `interface_mode == "access"`

    ## Classes and Methods

    - PortChannelAccessInterfaceOrchestrator.interface_type
    - PortChannelAccessInterfaceOrchestrator.interface_mode
    """
    assert PortChannelAccessInterfaceOrchestrator.interface_type == "portChannel"
    assert PortChannelAccessInterfaceOrchestrator.interface_mode == "access"


@pytest.mark.parametrize("check_mode", [False, True], ids=["normal", "check_mode"])
def test_port_channel_access_orchestrator_01400(check_mode: bool) -> None:
    """
    # Summary

    Verify `preflight` validates every target switch against the cached `capableSwitches` answer for `portChannel` / `access`, at
    scale: four port-channels on two switches cost exactly one switches GET and one `capableSwitches` GET, in normal and check mode.

    ## Test

    - Two NX-OS port-channels on switch A and two IOS-XE port-channels on the Catalyst; both switches are capable
    - `preflight` does not raise
    - One switches GET, one interface-list GET per switch for the member checks, then one `capableSwitches` GET: four responses

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight()
    - NDBaseInterfaceOrchestrator.validate_switches_capable()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access(f"{method_name}c")
        yield responses_pc_access(f"{method_name}d")
        yield responses_pc_access(f"{method_name}b")

    rest_send = _build_rest_send(ResponseGenerator(responses()), check_mode=check_mode)
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    models = [
        _build_pc_model(interface_name="port-channel501", ports=["Ethernet1/1"]),
        _build_pc_model(interface_name="port-channel502", ports=["Ethernet1/2"]),
        _build_xe_pc_model(
            interface_name="port-channel101",
            ports=["GigabitEthernet1/0/2"],
            switch_ip="192.168.12.181",
        ),
        _build_xe_pc_model(
            interface_name="port-channel109",
            ports=["GigabitEthernet1/0/3"],
            switch_ip="192.168.12.181",
        ),
    ]

    with does_not_raise():
        instance.preflight(models)

    paths = [response.get("REQUEST_PATH") for response in rest_send.responses]
    assert paths == [
        "/api/v1/manage/fabrics/fabric_1/switches",
        "/api/v1/manage/fabrics/fabric_1/switches/FDO11111AAA/interfaces",
        "/api/v1/manage/fabrics/fabric_1/switches/CAT9KV1701/interfaces",
        "/api/v1/manage/fabrics/fabric_1/capableSwitches?interfaceType=portChannel&mode=access",
    ]
    assert len(rest_send.responses) == 4


def test_port_channel_access_orchestrator_01410() -> None:
    """
    # Summary

    Verify `preflight` refuses a port-channel on a switch the controller does not list as capable of `portChannel` / `access`, outside
    check mode, naming the switch.

    ## Test

    - `capableSwitches` lists switch A only; the Catalyst is the target
    - `preflight` raises `RuntimeError` naming the Catalyst's switch id and the mode

    ## Classes and Methods

    - NDBaseInterfaceOrchestrator.preflight()
    - NDBaseInterfaceOrchestrator.validate_switches_capable()
    """
    method_name = inspect.stack()[0][3]

    def responses():
        yield responses_pc_access(f"{method_name}a")
        yield responses_pc_access("test_port_channel_access_orchestrator_01400d")
        yield responses_pc_access(f"{method_name}b")

    rest_send = _build_rest_send(ResponseGenerator(responses()))
    instance = PortChannelAccessInterfaceOrchestrator(rest_send=rest_send)
    model = _build_xe_pc_model(
        interface_name="port-channel101",
        ports=["GigabitEthernet1/0/2"],
        switch_ip="192.168.12.181",
    )

    with pytest.raises(
        RuntimeError,
        match=r"not capable of hosting interface_type='portChannel' mode='access'.*CAT9KV1701",
    ):
        instance.preflight([model])
