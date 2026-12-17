# Copyright: (c) 2026, Gaspard Micol (@gmicol) <gmicol@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Contract tests for shared offset pagination."""

from __future__ import annotations

from unittest.mock import Mock, call

import pytest

from ansible_collections.cisco.nd.plugins.module_utils.pagination import OffsetPaginator, PaginationError, decode_collection_page


def _page(*names: str, **envelope) -> dict:
    return {"items": [{"name": name} for name in names], **envelope}


def _collect(fetch: Mock, *, page_size: int = 2, max_pages: int = 10) -> list[dict]:
    return OffsetPaginator(page_size=page_size, max_pages=max_pages).collect(
        fetch_page=fetch,
        decode_page=lambda response: decode_collection_page(response, "items"),
        identity=lambda row: row["name"],
        context="test collection",
    )


@pytest.mark.parametrize("count", [{"total": "4"}, {"counts": {"remaining": 3}}])
def test_preserves_count_through_missing_metadata_and_stops_on_full_final_page(count: dict) -> None:
    fetch = Mock(side_effect=[_page("a", metadata=count), _page("b"), _page("c", "d")])
    assert _collect(fetch) == _page("a", "b", "c", "d")["items"]
    assert fetch.call_args_list == [call(0, 2), call(1, 2), call(2, 2)]


def test_probes_until_explicit_empty_when_no_metadata() -> None:
    fetch = Mock(side_effect=[_page("a"), _page("b"), _page()])
    assert _collect(fetch, max_pages=3) == _page("a", "b")["items"]
    assert fetch.call_args_list == [call(0, 2), call(1, 2), call(2, 2)]


@pytest.mark.parametrize(
    "responses,reason",
    [
        ([_page("a", meta={"total": 3}), _page("b"), _page()], "empty page"),
        ([_page("a", meta={"links": {"next": "?offset=1"}}), _page(meta={"links": {"next": None}})], "empty page"),
        ([_page("a", meta={"total": 4, "remaining": 2})], "contradictory total/remaining"),
        ([_page("a", meta={"total": 3, "links": {"next": None}})], "counts disagree with links.next"),
        ([_page("a", meta={"links": {"next": "?offset=2"}})], "does not match actual next offset"),
        ([_page("a", "b"), _page("a", "b")], "repeated page"),
        ([_page("a", "b"), _page("b", "c")], "duplicate row identity across pages"),
        ([_page("a", "a")], "duplicate row identity within one page"),
        ([{"items": [None]}], "row 0 has invalid type"),
        ([{}], "lacks required 'items' wrapper"),
        ([_page("a"), {}], "lacks required 'items' wrapper"),
    ],
)
def test_rejects_incomplete_or_malformed_collections(responses: list[dict], reason: str) -> None:
    with pytest.raises(PaginationError, match=reason) as exc:
        _collect(Mock(side_effect=responses))
    assert "test collection" in str(exc.value)
    assert "page_size=2" in str(exc.value)


@pytest.mark.parametrize("link", ["https://user:secret@[invalid?offset=1", "?offset=secret", "?secret=1"])
def test_invalid_link_diagnostics_omit_raw_values(link: str) -> None:
    with pytest.raises(PaginationError) as exc:
        _collect(Mock(return_value=_page("a", meta={"links": {"next": link}})))
    assert "secret" not in str(exc.value)
    assert exc.value.__cause__ is None


def test_identity_error_retains_direct_cause() -> None:
    with pytest.raises(PaginationError, match="row 0 has invalid identity") as exc:
        _collect(Mock(return_value={"items": [{"unexpected": "value"}]}))
    assert isinstance(exc.value.__cause__, KeyError)


def test_cap_counts_the_terminal_probe() -> None:
    fetch = Mock(side_effect=[_page("a")])
    with pytest.raises(PaginationError, match="maximum page limit 1.*unique_records=1"):
        _collect(fetch, max_pages=1)
    fetch.assert_called_once_with(0, 2)


def test_transport_failure_propagates() -> None:
    transport_error = RuntimeError("Request failed")
    fetch = Mock(side_effect=[_page("a"), transport_error])
    with pytest.raises(RuntimeError) as exc:
        _collect(fetch)
    assert exc.value is transport_error
