# Copyright: (c) 2026, Gaspard Micol (@gmicol) <gmicol@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Failures at the REST transport boundary."""


class RestTransportError(ValueError):
    """The Ansible connection failed before returning an HTTP response."""
