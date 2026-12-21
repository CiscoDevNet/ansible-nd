# Copyright: (c) 2026, Gaspard Micol (@gmicol) <gmicol@cisco.com>
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Options for post-write controller readback."""


class ModuleDocFragment:
    """Documentation for modules that support optional controller readback."""

    DOCUMENTATION = r"""
options:
  verify:
    description:
    - Read back controller configuration after the task's write and deployment operations.
    - A successful readback reports the observed configuration. Switch deployment has its own result.
    - Check mode, gathered state, and no-op runs skip readback.
    - If the read fails after successful writes, the task fails and retains its operation-derived C(changed) value.
    - If a write fails, an available readback can update C(after) while the task reports the original failure.
    type: dict
    suboptions:
      enabled:
        description: Enable the final readback. Omit this option or set it to V(false) to keep the usual module result.
        type: bool
        default: false
      attempts:
        description: Maximum attempts per eligible GET, including the initial request.
        type: int
        default: 5
      interval:
        description: Seconds between GET attempts. V(0) skips the delay.
        type: int
        default: 1
"""
