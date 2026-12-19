# Copyright: (c) 2026, Gaspard Micol (@gmicol) <gmicol@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, ClassVar

from ansible_collections.cisco.nd.plugins.module_utils.endpoints.base import NDEndpointBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.endpoints.v1.infra.aaa_local_users import (
    EpInfraAaaLocalUsersDelete,
    EpInfraAaaLocalUsersGet,
    EpInfraAaaLocalUsersPost,
    EpInfraAaaLocalUsersPut,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.models.local_user.local_user import LocalUserModel
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base import NDBaseOrchestrator


class LocalUserOrchestrator(NDBaseOrchestrator[LocalUserModel]):
    model_class: ClassVar[type[NDBaseModel]] = LocalUserModel
    supports_gathered_server_filtering: ClassVar[bool] = False

    create_endpoint: type[NDEndpointBaseModel] = EpInfraAaaLocalUsersPost
    update_endpoint: type[NDEndpointBaseModel] = EpInfraAaaLocalUsersPut
    delete_endpoint: type[NDEndpointBaseModel] = EpInfraAaaLocalUsersDelete
    query_one_endpoint: type[NDEndpointBaseModel] = EpInfraAaaLocalUsersGet
    query_all_endpoint: type[NDEndpointBaseModel] = EpInfraAaaLocalUsersGet

    def query_all(self) -> list[dict[str, Any]]:
        """Return user rows only after a successful, complete collection read."""
        endpoint = self.query_all_endpoint()
        response = self._request(path=endpoint.path, verb=endpoint.verb)
        if self.rest_send.return_code != 200:
            raise RuntimeError(f"Local-user inventory requires HTTP 200, received HTTP {self.rest_send.return_code}")
        local_users = response.get("localusers") if isinstance(response, Mapping) else None
        if not isinstance(local_users, list):
            raise RuntimeError("Local-user inventory response must contain a localusers list")
        return local_users
