# Copyright: (c) 2026, Mike Wiebe (@mikewiebe)
# SPDX-License-Identifier: GPL-3.0-or-later

"""Stage physical port defaults after exact AI VXLAN EVPN aggregate membership removal."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import re
from typing import TYPE_CHECKING

from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.interface_pagination import InterfaceOffsetPaginator
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.manage.manage_fabrics_network_attachments import (
    EpManageFabricsNetworkAttachmentsQueryPost,
)
from ansible_collections.cisco.nd.plugins.module_utils.enums import OperationType
from ansible_collections.cisco.nd.plugins.module_utils.interface_ai_ebgp_reset import (
    ResetTarget,
    ai_ebgp_reset_payload,
    matches_ai_ebgp_reset,
)
from ansible_collections.cisco.nd.plugins.module_utils.interface_membership import EthernetMembershipIndex, IndexedEthernetMember, MemberOwner
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_common import normalize_ethernet_interface_name

if TYPE_CHECKING:
    from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.ethernet_base import EthernetBaseOrchestrator

_ATTACHMENT_PORT = re.compile(r"(?:ethernet\d+(?:/\d+)+|(?:port-channel|po|vpc)\d+)", re.IGNORECASE)
_PAGE_SIZE = 10000


@dataclass(frozen=True)
class InterfaceMemberRetirement:
    """Remember the member and its owner while both can still be verified."""

    parent_key: tuple[int, str, str, str]
    switch_id: str
    interface_name: str
    parent_name: str
    old_channel_id: int
    target: ResetTarget


def _require_unprotected_policy(raw: Mapping, label: str) -> None:
    network_os = (raw.get("configData") or {}).get("networkOS") or {}
    policy = network_os.get("policy") or {}
    if (
        network_os.get("networkOSType") != "nx-os"
        or any(policy.get(field) not in (None, "") for field in ("extraConfig", "qosPolicy", "queuingPolicy"))
        or any(policy.get(field) is not None and policy[field] is not False and policy[field] != "false" for field in ("qos", "pfc", "ptp"))
    ):
        raise RuntimeError(f"AI VXLAN EVPN aggregate retirement cannot change protected configuration on {label}")


def require_current_retirement_owner(member: IndexedEthernetMember, owner: MemberOwner) -> None:
    """Exclude unqualified AI or freeform policies on the member or its parent."""
    _require_unprotected_policy(member.record, f"{member.switch_id}/{member.interface_name}")
    _require_unprotected_policy(owner.record, f"{owner.switch_id}/{owner.interface_name}")


def is_staged_retirement(memberships: EthernetMembershipIndex, raw: dict | None, target: ResetTarget, switch_id: str, name: str, channel_id: int) -> bool:
    """Recognize a typed default with only the old operational channel echo."""
    return (
        isinstance(raw, dict)
        and raw.get("switchId") == switch_id
        and str(raw.get("interfaceName") or "").casefold() == name.casefold()
        and matches_ai_ebgp_reset(raw, target, retired_channel_id=channel_id)
        and not memberships.claiming_parents(switch_id, name)
    )


def is_ai_retirement_command(line: str, mode: str, previous: set[str]) -> bool:
    """Admit the typed AI default and only removal of observed old CLI."""
    if mode == "access" and line in {"switchport mode access", "spanning-tree bpduguard enable", "spanning-tree port type edge"}:
        return True
    if mode == "routed" and line == "no switchport":
        return True
    return line.removeprefix("no ") in previous and re.fullmatch(r"no switchport (?:mode trunk|trunk allowed vlan (?:[0-9,-]+|none))", line) is not None


def preflight_member_retirements(ethernet: "EthernetBaseOrchestrator", retirements: Iterable[InterfaceMemberRetirement]) -> None:
    """Check fabric links and scoped Network attachments before touching the aggregate."""
    names_by_switch: dict[str, set[str]] = {}
    links = ethernet._fabric_link_endpoints(include_discovered=True)
    for item in retirements:
        for name in (item.interface_name, item.parent_name, f"port-channel{item.old_channel_id}"):
            key = name.casefold()
            if (item.switch_id, key) in links:
                raise RuntimeError(f"AI VXLAN EVPN aggregate retirement targets the fabric link {item.switch_id}/{name}")
            names_by_switch.setdefault(item.switch_id, set()).add(key)

    endpoint = EpManageFabricsNetworkAttachmentsQueryPost(fabric_name=ethernet.fabric_name)
    endpoint.endpoint_params.include_all = True
    endpoint.endpoint_params.is_consolidated = False

    def fetch_page(offset, max_items):
        endpoint.endpoint_params.max = max_items
        endpoint.endpoint_params.offset = offset
        return ethernet._request(path=endpoint.path, verb=endpoint.verb, data={"switchIds": sorted(names_by_switch)})

    def attachment_identity(row):
        name, switch_id = row.get("networkName"), row.get("switchId")
        if not isinstance(name, str) or not name or not isinstance(switch_id, str) or not switch_id:
            raise ValueError("Network attachment has no exact Network and switch identity")
        return switch_id, name

    check_mode = ethernet.rest_send.check_mode
    ethernet.rest_send.check_mode = False
    try:
        rows = InterfaceOffsetPaginator(page_size=_PAGE_SIZE).collect(
            fetch_page=fetch_page,
            identity=attachment_identity,
            collection_key="attachments",
            context="AI VXLAN EVPN retirement Network attachments",
            require_collection_wrapper=True,
        )
    finally:
        ethernet.rest_send.check_mode = check_mode
    for row in rows:
        _require_unattached_ports(row, names_by_switch, ethernet.fabric_name)


def _require_unattached_ports(row: dict, names_by_switch: dict[str, set[str]], fabric_name: str) -> None:
    if not isinstance(row, dict) or row.get("switchId") not in names_by_switch or row.get("switchFabricName") not in (None, fabric_name):
        raise RuntimeError("AI VXLAN EVPN retirement received an unexpected Network attachment target")
    if not isinstance(row.get("attach"), bool):
        raise RuntimeError("AI VXLAN EVPN retirement could not verify a Network attachment status")
    # An accepted staged detachment may retain the old interface list in ND.
    if row["attach"] is False:
        return
    interfaces = row.get("interfaces")
    if interfaces is not None and not isinstance(interfaces, list):
        raise RuntimeError("AI VXLAN EVPN retirement received malformed Network attachment interfaces")
    for interface in interfaces or []:
        if not isinstance(interface, dict) or interface.get("interfaceGroupName"):
            raise RuntimeError("AI VXLAN EVPN retirement cannot verify the members of a Network attachment group")
        range_text = interface.get("interfaceRange")
        if not isinstance(range_text, str):
            raise RuntimeError("AI VXLAN EVPN retirement could not verify the Network attachment interface names")
        names = [str(normalize_ethernet_interface_name(name.strip())).casefold() for name in range_text.split(",")]
        if any(not _ATTACHMENT_PORT.fullmatch(name) for name in names):
            raise RuntimeError("AI VXLAN EVPN retirement could not verify the Network attachment interface range")
        names = {f"port-channel{name[2:]}" if name.startswith("po") and name[2:].isdigit() else name for name in names}
        if names & names_by_switch[row["switchId"]]:
            raise RuntimeError(f"AI VXLAN EVPN retirement would change an attached interface on {row['switchId']}")


def stage_member_retirements(ethernet: "EthernetBaseOrchestrator", retirements: Iterable[InterfaceMemberRetirement], peer_ids: Mapping[str, str]) -> None:
    """Confirm configured detachment, stage the contextual default, and verify preview."""
    retirements = tuple(retirements)
    snapshot = ethernet.state_snapshot
    snapshot.invalidate_topology_evidence()
    preflight_member_retirements(ethernet, retirements)
    switch_ids = {item.switch_id for item in retirements}
    peers = dict(peer_ids)
    for switch_id in tuple(switch_ids):
        record = ethernet.fabric_context.get_switch_record(switch_id)
        if switch_id not in peers and (record or {}).get("vpcConfigured") is not False:
            # An ordinary port-channel can be on a paired switch too. Load
            # its exact peer before checking for a competing member claim.
            peer = ethernet._load_staged_detachment_peer(switch_id, load_peer_inventory=False)
            if peer is not None:
                peers[switch_id] = peer
                peers[peer] = switch_id
        if switch_id in peers:
            switch_ids.add(peers[switch_id])
    inventory = snapshot.refresh(switch_ids)
    members = EthernetMembershipIndex(inventory, peer_switch_ids=peers)
    corrections = []
    targets = []
    retired_channels = {}
    for item in retirements:
        name, switch_id = item.interface_name, item.switch_id
        current = inventory[switch_id].get(name.casefold())
        ethernet._require_ai_ebgp_reset_source(name, switch_id, current)
        policy = current["configData"]["networkOS"]["policy"]
        configured_id = policy.get("portChannelId")
        operational_id = (current.get("operData") or {}).get("portChannelId")
        # A configured reference would still declare ownership. Only the
        # numerical operational echo of the exact accepted old parent is safe.
        allowed_operational = {-1, 0, item.old_channel_id}
        if (
            members.get_member(switch_id, name) is not None
            or members.claiming_parents(switch_id, name)
            or configured_id is not None
            and configured_id != ""
            or operational_id is not None
            and not (
                isinstance(operational_id, int)
                and not isinstance(operational_id, bool)
                and operational_id in allowed_operational
                or isinstance(operational_id, str)
                and operational_id in {str(value) for value in allowed_operational}
            )
        ):
            raise RuntimeError(f"AI VXLAN EVPN ND still claims {switch_id}/{name} as an aggregate member")
        if ethernet._has_blocking_child_subinterfaces(name, switch_id):
            raise RuntimeError(f"AI VXLAN EVPN retirement found child subinterfaces on {switch_id}/{name}")
        targets.append((name, switch_id))
        retired_channels[name.casefold(), switch_id] = item.old_channel_id
        if not matches_ai_ebgp_reset(current, item.target, retired_channel_id=item.old_channel_id):
            corrections.append(item)

    for item in corrections:
        endpoint = ethernet._configure_endpoint(ethernet.update_endpoint(), switch_sn=item.switch_id)
        endpoint.set_identifiers(item.interface_name)
        ethernet._request(
            path=endpoint.path,
            verb=endpoint.verb,
            data=ai_ebgp_reset_payload(item.interface_name, item.switch_id, item.target),
            operation_type=OperationType.UPDATE,
        )
        if ethernet.rest_send.return_code not in (200, 204):
            raise RuntimeError(f"AI VXLAN EVPN member reset did not receive exact success for {item.switch_id}/{item.interface_name}")
    ethernet.verify_ai_ebgp_resets(targets, retired_channels=retired_channels)
    ethernet.queue_deploy_targets(targets)
