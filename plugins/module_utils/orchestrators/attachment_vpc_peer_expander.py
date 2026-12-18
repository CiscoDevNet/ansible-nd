# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared vPC peer expansion helpers for attachment payload planning."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from .attachment_state import instance_values

AttachmentKey = tuple[str, str]


class VpcAttachmentIndex:
    """Index one attachment snapshot without rewriting controller readback."""

    def __init__(self, details: Iterable[Any] | None, resource_name_field: str):
        self.rows: dict[AttachmentKey, dict[str, Any]] = {}
        self._neighbors: dict[AttachmentKey, set[AttachmentKey]] = {}
        for row in details or ():
            if not isinstance(row, dict):
                continue
            name, switch_id = row.get(resource_name_field), row.get("switchId")
            if not name or not switch_id:
                continue
            key = (name, switch_id)
            self.rows[key] = row
            peer_id = row.get("peerSwitchId")
            if peer_id:
                peer = (name, peer_id)
                self._neighbors.setdefault(key, set()).add(peer)
                self._neighbors.setdefault(peer, set()).add(key)

    @classmethod
    def from_details(cls, details: Iterable[Any] | VpcAttachmentIndex | None, resource_name_field: str) -> VpcAttachmentIndex:
        """Reuse an already-indexed snapshot, or index raw rows for a standalone caller."""
        return details if isinstance(details, cls) else cls(details, resource_name_field)

    def peer_for(self, key: AttachmentKey) -> AttachmentKey | None:
        neighbors = self._neighbors.get(key)
        if not neighbors:
            return None
        peer = next(iter(neighbors))
        if len(neighbors) != 1 or len(self._neighbors[peer]) != 1 or peer == key:
            raise ValueError(f"Cannot safely plan attachment '{key[0]}' on '{key[1]}': conflicting vPC peer metadata.")
        return peer

    def affected_keys(self, key: AttachmentKey) -> tuple[AttachmentKey, ...]:
        peer = self.peer_for(key)
        return (key, peer) if peer else (key,)

    def _new_binding(self, key: AttachmentKey, peer: AttachmentKey) -> bool:
        row = self.rows.get(key, {})
        return row.get("peerSwitchId") == peer[1] and row.get("attach") is False and str(row.get("status")).lower() in ("notapplicable", "na")

    def confirmed_new_pair(self, key: AttachmentKey, peer: AttachmentKey) -> bool:
        # Keep first-attach elision limited to reciprocal, explicitly new controller rows.
        return self._new_binding(key=key, peer=peer) and self._new_binding(key=peer, peer=key)


def single_member_first_attach_payloads(
    payloads: list[dict[str, Any]],
    requested: dict[tuple[str, str], dict[str, Any]],
    attachment_details: Iterable[Any] | VpcAttachmentIndex | None,
    resource_name_field: str,
) -> list[dict[str, Any]]:
    """Let ND attach an unnamed peer when both bindings are confirmed new."""
    if len(payloads) < 2 or not attachment_details:
        return payloads

    peers = VpcAttachmentIndex.from_details(attachment_details, resource_name_field)
    written = {(row[resource_name_field], row["switchId"]) for row in payloads}
    implicit = set()
    for key in written - requested.keys():
        source = peers.peer_for(key)
        if source in requested and source in written and peers.confirmed_new_pair(key, source):
            implicit.add(key)
    # Send just the source row: ND creates both bindings without copying local options.
    return [row for row in payloads if (row[resource_name_field], row["switchId"]) not in implicit]


def expand_desired_attachments_with_vpc_peers(
    desired: dict[tuple[str, str], dict[str, Any]],
    attachment_details: Iterable[Any] | VpcAttachmentIndex | None,
    resource_name_field: str,
    *,
    instance_values_model: type,
    resource_fields: tuple[str, ...] = (),
    peer_payload_mutator: Callable[[dict[str, Any], dict[str, Any], dict[str, Any]], None] | None = None,
) -> dict[tuple[str, str], dict[str, Any]]:
    """
    # Summary

    Add missing vPC peer attachment payloads from attachment-query metadata.

    Args:
        desired: Desired attachment payloads keyed by ``(resource_name, switch_id)``.
        attachment_details: Raw attachment-query rows containing ``peerSwitchId`` metadata.
        resource_name_field: API field that identifies the attached resource name.
        instance_values_model: Model that identifies writable switch-local options.
        resource_fields: Resource-wide intent fields that also apply to the inferred peer.
        peer_payload_mutator: Optional callback receiving the peer payload, peer readback, and source intent.

    Returns:
        Desired attachment payloads plus any missing vPC peer payloads.
    """
    if not desired or not attachment_details:
        return desired

    peers = VpcAttachmentIndex.from_details(attachment_details, resource_name_field)
    expanded = dict(desired)
    for key, payload in desired.items():
        peer_key = peers.peer_for(key)
        if peer_key is None or peer_key in expanded:
            continue

        # An inferred binding does not authorize copying the named switch's local settings.
        peer_payload = {resource_name_field: key[0], "switchId": peer_key[1], "attach": payload["attach"]}
        peer_payload.update({field: payload[field] for field in resource_fields if field in payload})
        peer_detail = peers.rows.get(peer_key, {})
        if peer_detail.get("attach") is True:
            saved_options = instance_values(peer_detail.get("instanceValues"), instance_values_model)
            if saved_options:
                peer_payload["instanceValues"] = saved_options
            if peer_detail.get("extraConfig") is not None:
                peer_payload["extraConfig"] = peer_detail["extraConfig"]
        if peer_payload_mutator is not None:
            peer_payload_mutator(peer_payload, peer_detail, payload)
        expanded[peer_key] = peer_payload

    return expanded
