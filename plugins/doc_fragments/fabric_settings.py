# Copyright: (c) 2026, Matt Tarkington (@mtarking)
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations


class ModuleDocFragment:
    """Connection and fabric selection options for fabric settings modules."""

    DOCUMENTATION = r"""
options:
  host:
    description:
    - IP address or hostname of Nexus Dashboard.
    - Defaults to the value of E(ND_HOST) when available.
    type: str
    aliases: [hostname]
  port:
    description:
    - REST connection port. The default depends on O(use_ssl).
    - Defaults to the value of E(ND_PORT) when available.
    type: int
  username:
    description:
    - Username for authentication.
    - Defaults to the value of E(ND_USERNAME) or E(ANSIBLE_NET_USERNAME) when available.
    type: str
  password:
    description:
    - Password for authentication.
    - Defaults to the value of E(ND_PASSWORD) or E(ANSIBLE_NET_PASSWORD) when available.
    type: str
  use_proxy:
    description:
    - Use a proxy if one is configured on the target host.
    - Defaults to the value of E(ND_USE_PROXY) when available.
    type: bool
  use_ssl:
    description:
    - Use HTTPS for the REST connection.
    - Defaults to the value of E(ND_USE_SSL) when available.
    type: bool
  validate_certs:
    description:
    - Validate the Nexus Dashboard TLS certificate.
    - Defaults to the value of E(ND_VALIDATE_CERTS) when available.
    type: bool
  login_domain:
    description:
    - Login domain for authentication.
    - Uses E(ND_LOGIN_DOMAIN) when available. The default login domain is V(DefaultAuth).
    type: str
  fabric_name:
    description:
    - Name of the existing fabric to manage on the connected Nexus Dashboard cluster.
    type: str
    required: true
notes:
- Keep C(ansible_persistent_log_messages) disabled. The connection carries the current fabric configuration and can include credentials.
"""
