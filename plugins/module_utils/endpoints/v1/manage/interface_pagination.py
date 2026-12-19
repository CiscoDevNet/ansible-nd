# Copyright: (c) 2026, Mike Wiebe (@mikewiebe) mwiebe@cisco.com

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Compatibility facade for offset pagination of ND interface collections."""

from __future__ import annotations

from collections.abc import Callable, Hashable, Mapping
from typing import Any

from ansible_collections.cisco.nd.plugins.module_utils.pagination import OffsetPaginator, PaginationError, decode_collection_page


class InterfacePaginationError(PaginationError):
    """Raised when a complete interface collection cannot be proven."""


class InterfaceOffsetPaginator:
    """Collect interface rows using the established wrapper and short-page rules."""

    DEFAULT_PAGE_SIZE = 500
    DEFAULT_MAX_PAGES = 1000

    def __init__(self, *, page_size: int = DEFAULT_PAGE_SIZE, max_pages: int = DEFAULT_MAX_PAGES) -> None:
        self._paginator = OffsetPaginator(page_size=page_size, max_pages=max_pages)

    @property
    def page_size(self) -> int:
        return self._paginator.page_size

    @property
    def max_pages(self) -> int:
        return self._paginator.max_pages

    def collect(
        self,
        *,
        fetch_page: Callable[[int, int], Any],
        identity: Callable[[Mapping[str, Any]], Hashable],
        collection_key: str = "interfaces",
        context: str = "interface collection",
        require_collection_wrapper: bool = False,
    ) -> list[dict[str, Any]]:
        """Return every interface row or raise instead of returning partial state."""
        if not collection_key:
            raise ValueError("InterfaceOffsetPaginator collection_key must be non-empty.")
        try:
            return self._paginator.collect(
                fetch_page=fetch_page,
                decode_page=lambda response: decode_collection_page(response, collection_key, require_collection_wrapper=require_collection_wrapper),
                identity=identity,
                context=context,
                short_page_is_terminal=True,
                identity_label="interface identity",
                include_identity_details=True,
            )
        except PaginationError as error:
            # The switch catalog retry inspects the original identity error.
            raise InterfacePaginationError(str(error)) from error.__cause__
