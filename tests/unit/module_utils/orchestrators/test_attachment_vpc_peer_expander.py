# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Unit tests for shared attachment vPC peer expansion helpers."""

from __future__ import annotations

from typing import Any

import pytest

from ansible_collections.cisco.nd.plugins.module_utils.models.manage_networks.network_attachment_models import NetworkAttachmentInstanceValuesModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_vrfs.vrf_attachment_models import VrfAttachmentInstanceValuesModel
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.attachment_vpc_peer_expander import (
    VpcAttachmentIndex,
    expand_desired_attachments_with_vpc_peers,
    single_member_first_attach_payloads,
)


@pytest.mark.parametrize("missing_direction", ["A", "B"])
def test_index_resolves_a_single_direction_without_changing_readback_or_crossing_resources(missing_direction):
    details = [{"networkName": "BLUE", "switchId": "A"}, {"networkName": "BLUE", "switchId": "B"}]
    for row, peer_id in zip(details, ("B", "A")):
        if row["switchId"] != missing_direction:
            row["peerSwitchId"] = peer_id
    details.append({"networkName": "OTHER", "switchId": "A"})
    peers = VpcAttachmentIndex(details, "networkName")

    assert peers.peer_for(("BLUE", "A")) == ("BLUE", "B")
    assert peers.peer_for(("BLUE", "B")) == ("BLUE", "A")
    assert peers.peer_for(("OTHER", "A")) is None
    assert "peerSwitchId" not in peers.rows[("BLUE", missing_direction)]
    assert VpcAttachmentIndex.from_details(peers, "networkName") is peers


def test_expand_desired_attachments_with_vpc_peers_adds_missing_peer() -> None:
    desired = {
        ("BLUE", "SERIAL1"): {
            "vrfName": "BLUE",
            "switchId": "SERIAL1",
            "attach": True,
        }
    }
    attachment_details = [
        {
            "vrfName": "BLUE",
            "switchId": "SERIAL1",
            "peerSwitchId": "SERIAL2",
            "attach": False,
        }
    ]

    expanded = expand_desired_attachments_with_vpc_peers(desired, attachment_details, "vrfName", instance_values_model=VrfAttachmentInstanceValuesModel)

    assert expanded == {
        ("BLUE", "SERIAL1"): {
            "vrfName": "BLUE",
            "switchId": "SERIAL1",
            "attach": True,
        },
        ("BLUE", "SERIAL2"): {
            "vrfName": "BLUE",
            "switchId": "SERIAL2",
            "attach": True,
        },
    }


def test_expand_desired_attachments_with_vpc_peers_applies_peer_payload_mutator() -> None:
    desired = {
        ("BLUE_NET", "SERIAL1"): {
            "networkName": "BLUE_NET",
            "switchId": "SERIAL1",
            "interfaces": [{"interfaceRange": "Ethernet1/1", "mode": "trunk"}],
            "attach": True,
        }
    }
    attachment_details = [
        {
            "networkName": "BLUE_NET",
            "switchId": "SERIAL1",
            "peerSwitchId": "SERIAL2",
            "attach": False,
        }
    ]

    def clear_interfaces(peer_payload: dict[str, Any], peer_detail: dict[str, Any], source_payload: dict[str, Any]) -> None:
        assert peer_detail == {}
        assert "interfaces" in source_payload and "interfaces" not in peer_payload
        peer_payload["interfaces"] = []

    expanded = expand_desired_attachments_with_vpc_peers(
        desired,
        attachment_details,
        "networkName",
        instance_values_model=NetworkAttachmentInstanceValuesModel,
        peer_payload_mutator=clear_interfaces,
    )

    assert expanded[("BLUE_NET", "SERIAL2")] == {
        "networkName": "BLUE_NET",
        "switchId": "SERIAL2",
        "interfaces": [],
        "attach": True,
    }


def test_expand_desired_attachments_with_vpc_peers_preserves_existing_peer_payload() -> None:
    desired = {
        ("BLUE", "SERIAL1"): {"vrfName": "BLUE", "switchId": "SERIAL1", "attach": True},
        ("BLUE", "SERIAL2"): {"vrfName": "BLUE", "switchId": "SERIAL2", "attach": True, "vlanId": 2001},
    }
    attachment_details = [{"vrfName": "BLUE", "switchId": "SERIAL1", "peerSwitchId": "SERIAL2"}]

    expanded = expand_desired_attachments_with_vpc_peers(desired, attachment_details, "vrfName", instance_values_model=VrfAttachmentInstanceValuesModel)

    assert expanded == desired


@pytest.mark.parametrize("name_field", ["networkName", "vrfName"])
@pytest.mark.parametrize("case", ["new", "mixed", "pending", "missing", "one_sided", "conflicting", "explicit_peer", "other_resource"])
def test_single_member_first_attach_requires_confirmed_unused_pair(name_field, case):
    source = {name_field: "BLUE", "switchId": "A", "attach": True}
    peer = {name_field: "RED" if case == "other_resource" else "BLUE", "switchId": "B", "attach": True}
    payloads = [source, peer]
    requested = {("BLUE", "A"): source}
    if case == "explicit_peer":
        requested[("BLUE", "B")] = peer
    details = [
        {**source, "attach": case == "mixed", "status": "notApplicable", "peerSwitchId": "B"},
        {**peer, "attach": False, "status": "pending" if case == "pending" else "notApplicable", "peerSwitchId": "C" if case == "conflicting" else "A"},
    ]
    if case == "missing":
        details.pop()
    elif case == "one_sided":
        details[1].pop("peerSwitchId")
    elif case == "conflicting":
        with pytest.raises(ValueError, match="conflicting vPC peer metadata"):
            single_member_first_attach_payloads(payloads, requested, details, name_field)
        return

    assert single_member_first_attach_payloads(payloads, requested, details, name_field) == ([source] if case == "new" else payloads)
