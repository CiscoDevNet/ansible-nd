# Copyright: (c) 2026, Gaspard Micol (@gmicol) <gmicol@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Opt-in offset pagination for Nexus Dashboard collection queries."""

from __future__ import annotations

from collections.abc import Callable, Hashable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlsplit


class PaginationError(RuntimeError):
    """A collection response could not be validated as complete."""


@dataclass(frozen=True)
class PageMetadata:
    """Continuation evidence normalized from one response envelope."""

    total: int | None = None
    remaining: int | None = None
    has_next: bool | None = None
    next_offset: int | None = None


def _parse_count(value: Any, name: str) -> int:
    if isinstance(value, str) and value.strip().isdecimal():
        try:
            value = int(value.strip())
        except ValueError:
            raise PaginationError(f"invalid {name} metadata") from None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PaginationError(f"invalid {name} metadata")
    return value


def _read_count(metadata: Mapping[str, Any], counts: Mapping[str, Any], name: str) -> int | None:
    nested = counts.get(name)
    top_level = metadata.get(name)
    if nested is not None:
        nested = _parse_count(nested, name)
    if top_level is not None:
        top_level = _parse_count(top_level, name)
    if nested is not None and top_level is not None and nested != top_level:
        raise PaginationError(f"contradictory nested/top-level {name} metadata ({nested} != {top_level})")
    return nested if nested is not None else top_level


def _next_link_offset(link: str) -> int:
    try:
        values = parse_qs(urlsplit(link).query, keep_blank_values=True).get("offset", [])
    except ValueError:
        raise PaginationError("invalid links.next URL") from None
    if len(values) != 1:
        raise PaginationError("links.next must contain exactly one offset query value")
    return _parse_count(values[0], "offset")


def _read_metadata(response: Mapping[str, Any]) -> PageMetadata:
    if "meta" in response and "metadata" in response:
        raise PaginationError("response supplies both 'meta' and 'metadata' wrappers")
    key = "metadata" if "metadata" in response else "meta"
    metadata = response.get(key, {})
    if not isinstance(metadata, Mapping):
        raise PaginationError(f"invalid {key!r} type {type(metadata).__name__}")
    counts = metadata.get("counts")
    if counts is not None and not isinstance(counts, Mapping):
        raise PaginationError(f"invalid {key}.counts type {type(counts).__name__}")
    links = metadata.get("links")
    if links is not None and not isinstance(links, Mapping):
        raise PaginationError(f"invalid {key}.links type {type(links).__name__}")
    total = _read_count(metadata, counts or {}, "total")
    remaining = _read_count(metadata, counts or {}, "remaining")

    if links is None or "next" not in links:
        return PageMetadata(total, remaining)
    link = links["next"]
    if link is not None and not isinstance(link, str):
        raise PaginationError(f"invalid {key}.links.next type {type(link).__name__}")
    return PageMetadata(total, remaining, bool(link), _next_link_offset(link) if link else None)


def decode_collection_page(
    response: Any,
    collection_key: str,
    *,
    require_collection_wrapper: bool = True,
) -> tuple[list[dict[str, Any]], PageMetadata]:
    """Decode an ND object with a named list and optional page metadata."""
    if not isinstance(response, Mapping):
        raise PaginationError(f"invalid response type {type(response).__name__}")
    if collection_key not in response and (response or require_collection_wrapper):
        raise PaginationError(f"response lacks required {collection_key!r} wrapper")
    rows = response.get(collection_key, [])
    if not isinstance(rows, list):
        raise PaginationError(f"invalid {collection_key!r} wrapper type {type(rows).__name__}")
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise PaginationError(f"row {index} has invalid type {type(row).__name__}")
    return rows, _read_metadata(response)


def _page_identities(
    rows: list[dict[str, Any]],
    identity: Callable[[Mapping[str, Any]], Hashable],
    label: str,
    include_identity_details: bool,
) -> tuple[Hashable, ...]:
    page_ids: list[Hashable] = []
    seen: set[Hashable] = set()
    for index, row in enumerate(rows):
        try:
            row_id = identity(row)
            hash(row_id)
        except Exception as error:
            detail = f": {error}" if include_identity_details else ""
            raise PaginationError(f"row {index} has invalid identity{detail}") from error
        if row_id in seen:
            detail = f" {row_id!r}" if include_identity_details else ""
            raise PaginationError(f"duplicate {label}{detail} within one page")
        seen.add(row_id)
        page_ids.append(row_id)
    return tuple(page_ids)


def _continuation(
    metadata: PageMetadata,
    next_offset: int,
    expected_total: int | None,
) -> tuple[bool | None, int | None]:
    """Reconcile page-local evidence with the total observed earlier in the scan."""
    page_total = metadata.total
    if page_total is None and metadata.remaining is not None:
        page_total = next_offset + metadata.remaining
    if page_total is not None:
        if expected_total is not None and page_total != expected_total:
            raise PaginationError(f"pagination total changed from {expected_total} to {page_total}")
        expected_total = page_total
    if expected_total is not None:
        remaining = expected_total - next_offset
        if remaining < 0:
            raise PaginationError(f"received rows exceed expected total {expected_total}")
        if metadata.remaining is not None and metadata.remaining != remaining:
            raise PaginationError(f"contradictory total/remaining metadata (expected remaining={remaining})")

    if metadata.has_next and metadata.next_offset != next_offset:
        raise PaginationError(f"links.next offset {metadata.next_offset} does not match actual next offset {next_offset}")
    if expected_total is None:
        return metadata.has_next, None
    more = next_offset < expected_total
    if metadata.has_next is not None and metadata.has_next != more:
        raise PaginationError("contradictory pagination metadata (counts disagree with links.next)")
    return more, expected_total


class OffsetPaginator:
    """Collect every row in a single fixed scope or raise an error.

    The caller fetches each page through its normal request path and decodes the
    response before any filtering or transformation. Links supply evidence about
    continuation. Requests always use the next offset computed from raw rows.
    """

    def __init__(self, *, page_size: int, max_pages: int) -> None:
        for name, value in (("page_size", page_size), ("max_pages", max_pages)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{type(self).__name__} {name} must be a positive integer.")
        self.page_size = page_size
        self.max_pages = max_pages

    def collect(
        self,
        *,
        fetch_page: Callable[[int, int], Any],
        decode_page: Callable[[Any], tuple[list[dict[str, Any]], PageMetadata]],
        identity: Callable[[Mapping[str, Any]], Hashable],
        context: str,
        short_page_is_terminal: bool = False,
        identity_label: str = "row identity",
        include_identity_details: bool = False,
    ) -> list[dict[str, Any]]:
        """Return rows in wire order after validating progress and completion.

        With legacy short-page completion, a preceding next link can lead to a
        terminal empty page. Current continuation metadata and outstanding
        counts still take precedence.
        """
        records: list[dict[str, Any]] = []
        seen: set[Hashable] = set()
        signatures: set[tuple[Hashable, ...]] = set()
        expected_total: int | None = None
        link_promised_rows = False

        for page_number in range(1, self.max_pages + 1):
            offset = len(records)
            metadata = None
            try:
                response = fetch_page(offset, self.page_size)
                page, metadata = decode_page(response)
                signature = _page_identities(page, identity, identity_label, include_identity_details)
                if signature and signature in signatures:
                    raise PaginationError("repeated page")
                for row_id in signature:
                    if row_id in seen:
                        detail = f" {row_id!r}" if include_identity_details else ""
                        raise PaginationError(f"duplicate {identity_label}{detail} across pages")

                more, expected_total = _continuation(metadata, offset + len(page), expected_total)
                if not page and (more or (link_promised_rows and not short_page_is_terminal)):
                    raise PaginationError("empty page while metadata reports more records")
                if more is None:
                    more = bool(page) and (not short_page_is_terminal or len(page) >= self.page_size)
                records.extend(page)
                if not more:
                    return records
                if page_number == self.max_pages:
                    raise PaginationError(f"maximum page limit {self.max_pages} reached")

                seen.update(signature)
                signatures.add(signature)
                link_promised_rows = metadata.has_next is True
            except PaginationError as error:
                raise PaginationError(
                    f"Cannot complete {context}: {error}; offset={offset}, page_size={self.page_size}, "
                    f"pages_fetched={page_number}, unique_records={len(records)}, metadata={metadata!r}."
                ) from error.__cause__

        raise AssertionError("OffsetPaginator loop exited without returning or raising")
