# Copyright: (c) 2026, Akshayanat C S (@achengam) <achengam@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Shared vPC peer expansion helpers for attachment payload planning."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from .attachment_state import instance_values


def single_member_first_attach_payloads(
    payloads: list[dict[str, Any]],
    requested: dict[tuple[str, str], dict[str, Any]],
    attachment_details: list[dict[str, Any]] | None,
    resource_name_field: str,
) -> list[dict[str, Any]]:
    """Let ND attach an unnamed peer when both bindings are confirmed new."""
    if len(payloads) < 2 or not attachment_details:
        return payloads

    new_bindings = {
        (row.get(resource_name_field), row.get("switchId")): row.get("peerSwitchId")
        for row in attachment_details
        if isinstance(row, dict) and row.get("attach") is False and str(row.get("status")).lower() in ("notapplicable", "na")
    }
    written = {(row[resource_name_field], row["switchId"]) for row in payloads}
    implicit = set()
    for name, switch_id in written - requested.keys():
        source_id = new_bindings.get((name, switch_id))
        source = (name, source_id)
        if source in requested and source in written and new_bindings.get(source) == switch_id:
            implicit.add((name, switch_id))
    # Send just the source row: ND creates both bindings without copying local options.
    return [row for row in payloads if (row[resource_name_field], row["switchId"]) not in implicit]


def expand_desired_attachments_with_vpc_peers(
    desired: dict[tuple[str, str], dict[str, Any]],
    attachment_details: Iterable[Any] | None,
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

    detail_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for attachment in attachment_details:
        if not isinstance(attachment, dict):
            continue
        resource_name = attachment.get(resource_name_field)
        switch_id = attachment.get("switchId")
        if resource_name and switch_id:
            detail_by_key[(resource_name, switch_id)] = attachment

    expanded = dict(desired)
    for key, payload in desired.items():
        detail = detail_by_key.get(key)
        peer_switch_id = detail.get("peerSwitchId") if detail else None
        if not peer_switch_id:
            continue

        peer_key = (key[0], peer_switch_id)
        if peer_key in expanded:
            continue

        # An inferred binding does not authorize copying the named switch's local settings.
        peer_payload = {resource_name_field: key[0], "switchId": peer_switch_id, "attach": payload["attach"]}
        peer_payload.update({field: payload[field] for field in resource_fields if field in payload})
        peer_detail = detail_by_key.get(peer_key, {})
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
