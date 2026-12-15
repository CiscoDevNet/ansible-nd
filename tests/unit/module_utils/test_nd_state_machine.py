# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Allen Robel (@allenrobel)

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""
Unit tests for `NDStateMachine` preflight wiring.

Verifies that `manage_state` invokes the orchestrator's preflight hooks at points that run BEFORE
mutation operations are gated by check mode:

- For create/update states (merged/replaced/overridden) `preflight_create` (policy-required-on-create, issue #350)
  runs FIRST, with only the create subset (proposed items not present in the existing inventory): it is local-only,
  so it fails before any API-backed preflight and before `existing` is mutated (PR #362 review). An already-present
  item re-submitted without a policy is not a create and is not validated.
- `preflight` (capability, PR #275 / issue #273) is then called over the proposed set, in check mode as well as
  normal mode, even though the underlying create/update calls are skipped in check mode.
- `prepare_mutations` runs only after both preflight hooks succeed and before normal create/update reconciliation.
- For `deleted` state neither `preflight` nor `preflight_create` is called (removing configuration does not depend on
  capability, and a policy-less item is correct for delete -- the documented out-of-scope decision); instead
  `preflight_delete` (PR #550 review) runs over the existing items about to be deleted, before the check-mode gate, so
  delete-specific guards (ethernet's port-channel member refusal, switch resolution) fire in a dry run too. The
  fabric-wide `overridden` delete set is not routed through it.

These drive the full `NDStateMachine.manage_state` path with a spy orchestrator instance, so they cover
the seam the per-method capability tests in `test_base_interface.py` cannot: the check-mode skip lives in
`NDStateMachine._execute_operation`, not in the orchestrator.
"""

# pylint: disable=disallowed-name,protected-access,redefined-outer-name,too-many-lines,unused-argument

from __future__ import absolute_import, annotations, division, print_function

from copy import deepcopy
from typing import ClassVar, Literal

__metaclass__ = type  # pylint: disable=invalid-name

import pytest
import ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine as state_machine_module
from ansible_collections.cisco.nd.plugins.module_utils.common.exceptions import NDStateMachineError
from ansible_collections.cisco.nd.plugins.module_utils.enums import HttpVerbEnum
from ansible_collections.cisco.nd.plugins.module_utils.models.acl.acl import AclModel
from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.models.fabric_update_group.fabric_update_group import FabricUpdateGroupModel
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_access_interface import EthernetAccessInterfaceModel
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.ethernet_trunk_host_interface import EthernetTrunkHostInterfaceModel
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.loopback_interface import LoopbackInterfaceModel
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.vpc_access_interface import AccessVpcHostInterfaceModel
from ansible_collections.cisco.nd.plugins.module_utils.models.interfaces.vpc_trunk_host_interface import TrunkVpcHostInterfaceModel
from ansible_collections.cisco.nd.plugins.module_utils.models.local_user.local_user import LocalUserModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_community_list.manage_community_list import CommunityListModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_extended_community_list.manage_extended_community_list import ExtendedCommunityListModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_prefix_list.manage_prefix_list import PrefixListModel
from ansible_collections.cisco.nd.plugins.module_utils.models.manage_route_map.manage_route_map import RouteMapModel
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_machine import NDStateMachine
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_reconciliation import (
    MutationOutcome,
    MutationResourceOutcome,
    MutationResult,
    MutationResultError,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.loopback_interface import LoopbackInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.types import MutationResponseType, ResponseType
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import ResponseHandler
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import RestSend
from ansible_collections.cisco.nd.tests.unit.module_utils.common_utils import does_not_raise
from ansible_collections.cisco.nd.tests.unit.module_utils.mock_ansible_module import MockAnsibleModule
from ansible_collections.cisco.nd.tests.unit.module_utils.response_generator import ResponseGenerator
from ansible_collections.cisco.nd.tests.unit.module_utils.sender_file import Sender


class _SpyLoopbackOrchestrator(LoopbackInterfaceOrchestrator):
    """Spy subclass that records mutation/preflight calls instead of issuing HTTP.

    `query_all` returns an empty inventory (so `before`/`existing` start empty), and every CRUD plus
    `preflight` method records `(name, args)` on `self._calls`. This lets a test assert exactly which
    orchestrator entry points `manage_state` reached, without driving real REST traffic.
    """

    def model_post_init(self, __context) -> None:
        super().model_post_init(__context)
        self._calls: list[tuple] = []
        self._update_kwargs: list[dict] = []
        self._reconcile_no_diff_changed = False
        self._reconcile_no_diff_error: Exception | None = None
        self._reconcile_absent_delete_changed = False

    def query_all(self, model_instance=None, **kwargs) -> ResponseType:
        return []

    def preflight(self, model_instances) -> None:
        self._calls.append(("preflight", list(model_instances)))

    def preflight_create(self, model_instances) -> None:
        # Record-only, mirroring the `preflight` spy: the guard's own logic is covered in
        # test_base_interface.py; here we assert only that manage_state reaches it with the create subset.
        self._calls.append(("preflight_create", list(model_instances)))

    def prepare_mutations(self, existing, proposed, check_mode=False) -> None:
        self._calls.append(("prepare_mutations", check_mode))

    def preflight_delete(self, model_instances) -> None:
        self._calls.append(("preflight_delete", list(model_instances)))

    def reconcile_no_diff(self, model_instances) -> bool:
        self._calls.append(("reconcile_no_diff", list(model_instances)))
        if self._reconcile_no_diff_error is not None:
            raise self._reconcile_no_diff_error
        return self._reconcile_no_diff_changed

    def reconcile_absent_deletes(self, model_instances) -> bool:
        self._calls.append(("reconcile_absent_deletes", list(model_instances)))
        return self._reconcile_absent_delete_changed

    def create(self, model_instance, **kwargs) -> ResponseType:
        self._calls.append(("create", model_instance))
        return {}

    def create_bulk(self, model_instances, **kwargs) -> ResponseType:
        self._calls.append(("create_bulk", list(model_instances)))
        return {}

    def update(self, model_instance, **kwargs) -> ResponseType:
        self._calls.append(("update", model_instance))
        self._update_kwargs.append(kwargs)
        return {}

    def delete(self, model_instance, **kwargs) -> None:
        self._calls.append(("delete", model_instance))

    def delete_bulk(self, model_instances, **kwargs) -> None:
        self._calls.append(("delete_bulk", list(model_instances)))


def _build_rest_send() -> RestSend:
    """Build a minimal `RestSend` for spy construction; the spy never exercises it."""
    sender = Sender()
    sender.ansible_module = MockAnsibleModule()
    sender.gen = ResponseGenerator(iter(()))

    rest_send = RestSend({"check_mode": False, "fabric_name": "fabric_1"})
    rest_send.sender = sender
    rest_send.response_handler = ResponseHandler()
    rest_send.unit_test = True
    rest_send.timeout = 1
    return rest_send


def _build_module(state: str, check_mode: bool, config: list[dict]) -> MockAnsibleModule:
    """Build a `MockAnsibleModule` with the params `NDStateMachine` reads."""
    module = MockAnsibleModule()
    module.check_mode = check_mode
    module.no_log_values = set()
    module.params = {
        "state": state,
        "config": config,
        "output_level": "normal",
        "ignore_errors": False,
        "fabric_name": "fabric_1",
    }
    return module


def _build_state_machine(state: str, check_mode: bool, config: list[dict]) -> NDStateMachine:
    """Construct an `NDStateMachine` wired to the spy orchestrator instance."""
    spy = _SpyLoopbackOrchestrator(rest_send=_build_rest_send())
    module = _build_module(state=state, check_mode=check_mode, config=config)
    return NDStateMachine(module=module, model_orchestrator=spy)


_CONFIG = [{"switch_ip": "192.168.12.151", "interface_name": "loopback10"}]


def test_nd_state_machine_00100() -> None:
    """
    # Summary

    Verify `manage_state` runs `preflight` in check mode for `merged`, while the mutation (`create_bulk`)
    is skipped -- proving the preflight executes ahead of the check-mode gate in `_execute_operation`.

    ## Test

    - `state: merged`, `check_mode: True`, one proposed interface (new vs empty inventory)
    - `preflight_create` is recorded first over the create subset, then `preflight` (both run before the check-mode gate)
    - No `create`/`create_bulk` call is recorded (skipped in check mode)

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - NDBaseInterfaceOrchestrator.preflight()
    - NDBaseInterfaceOrchestrator.preflight_create()
    """
    instance = _build_state_machine(state="merged", check_mode=True, config=_CONFIG)

    with does_not_raise():
        instance.manage_state()

    calls = instance.model_orchestrator._calls
    names = [name for name, _ in calls]
    assert names == ["preflight_create", "preflight", "prepare_mutations"]
    # preflight_create receives the single new item (create subset)
    assert [m.get_identifier_value() for m in calls[0][1]] == [("192.168.12.151", "loopback10")]
    assert len(calls[1][1]) == 1
    assert calls[1][1][0].get_identifier_value() == ("192.168.12.151", "loopback10")
    assert calls[2] == ("prepare_mutations", True)


def test_nd_state_machine_00110() -> None:
    """
    # Summary

    Verify `manage_state` runs `preflight` AND the mutation in NORMAL mode for `merged` -- the contrast to
    `test_nd_state_machine_00100` that proves the skipped mutation there is driven by check mode, not by an
    empty work set. `preflight` precedes the mutation.

    ## Test

    - `state: merged`, `check_mode: False`, one proposed interface
    - `preflight_create`, then `preflight`, then `prepare_mutations`, then `create_bulk` are recorded
      (loopback supports bulk create)
    - Both preflights and mutation preparation precede normal reconciliation

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - NDStateMachine._manage_create_update_state()
    - NDBaseInterfaceOrchestrator.preflight()
    - NDBaseInterfaceOrchestrator.preflight_create()
    """
    instance = _build_state_machine(state="merged", check_mode=False, config=_CONFIG)

    with does_not_raise():
        instance.manage_state()

    names = [name for name, _ in instance.model_orchestrator._calls]
    assert names == ["preflight_create", "preflight", "prepare_mutations", "create_bulk"]
    assert instance.model_orchestrator._calls[2] == ("prepare_mutations", False)


def test_nd_state_machine_00120() -> None:
    """
    # Summary

    Verify `manage_state` does NOT call `preflight` or `preflight_create` for `deleted` state, documenting the out-of-scope
    decision: removing configuration does not depend on a switch's capability to host the interface type. The delete-specific
    `preflight_delete` hook IS called (see 00240).

    ## Test

    - `state: deleted`, `check_mode: True`, one proposed interface
    - Neither `preflight` nor `preflight_create` is recorded (a policy-less item is correct for delete)
    - No mutation is recorded either (nothing matches the empty inventory, and check mode skips mutations)

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - NDStateMachine._manage_delete_state()
    """
    instance = _build_state_machine(state="deleted", check_mode=True, config=_CONFIG)

    with does_not_raise():
        instance.manage_state()

    names = [name for name, _ in instance.model_orchestrator._calls]
    assert "preflight" not in names
    assert "preflight_create" not in names
    assert "prepare_mutations" not in names


def test_nd_state_machine_00125() -> None:
    """
    # Summary

    Verify a real `deleted` operation records the removed items into `removed`, so
    downstream save/deploy gates (e.g. nd_manage_tor) trigger on removals -- not
    just create/update. `sent` must stay create/update-only: fabric and policy
    group modules treat it as "objects that still exist and can be saved/deployed".

    ## Test

    - `state: deleted`, one proposed item that matches a seeded existing item
    - `delete_bulk` is recorded, `removed` contains the deleted item, `sent` is empty

    ## Classes and Methods

    - NDStateMachine._manage_delete_state()
    """
    instance = _build_state_machine(state="deleted", check_mode=False, config=_CONFIG)
    # Seed existing so the proposed item resolves to a real deletion.
    instance.existing = instance.proposed.copy()
    instance.before = instance.existing.copy()

    with does_not_raise():
        instance._manage_delete_state()

    names = [name for name, _ in instance.model_orchestrator._calls]
    assert "delete_bulk" in names
    assert len(instance.removed) == 1
    assert len(instance.sent) == 0


def test_nd_state_machine_00130() -> None:
    """
    # Summary

    Verify `manage_state` runs `preflight` over the proposed (desired-config) set for `overridden` state in check
    mode. The delete half of `overridden` (`_manage_override_deletions`) is intentionally not preflighted, matching
    the `deleted` scope decision.

    ## Test

    - `state: overridden`, `check_mode: True`, one proposed interface
    - `preflight` is recorded exactly once, with the proposed model, after the policy guard
    - No mutation is recorded (check mode)

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - NDBaseInterfaceOrchestrator.preflight()
    """
    instance = _build_state_machine(state="overridden", check_mode=True, config=_CONFIG)

    with does_not_raise():
        instance.manage_state()

    calls = instance.model_orchestrator._calls
    names = [name for name, _ in calls]
    assert names.count("preflight") == 1
    assert names[0] == "preflight_create"
    assert names[1] == "preflight"
    assert names[2] == "prepare_mutations"
    assert len(calls[1][1]) == 1


def test_nd_state_machine_00135() -> None:
    """
    # Summary

    Verify an `overridden` run that only removes items records those removals
    into `removed`, so save/deploy gates (e.g. nd_manage_tor) trigger on override
    deletions. `sent` must stay empty so fabric modules, which build their
    save/deploy target list from `sent`, never target a just-deleted fabric.

    ## Test

    - Seed an existing association absent from the (empty) proposed config
    - `_manage_override_deletions` deletes it and records it in `removed`

    ## Classes and Methods

    - NDStateMachine._manage_override_deletions()
    """
    donor = _build_state_machine(state="deleted", check_mode=False, config=_CONFIG)
    instance = _build_state_machine(state="overridden", check_mode=False, config=[])
    # before/existing hold an association that is not in the (empty) proposed.
    instance.existing = donor.proposed.copy()
    instance.before = donor.proposed.copy()

    with does_not_raise():
        instance._manage_override_deletions()

    names = [name for name, _ in instance.model_orchestrator._calls]
    assert "delete_bulk" in names
    assert len(instance.removed) == 1
    assert len(instance.sent) == 0


class _ExistingLoopbackSpy(_SpyLoopbackOrchestrator):
    """Spy whose inventory already contains loopback10, so a re-submitted policy-less item is not a create."""

    def query_all(self, model_instance=None, **kwargs) -> ResponseType:
        return [
            {
                "switchIp": "192.168.12.151",
                "interfaceName": "loopback10",
                "interfaceType": "loopback",
            }
        ]


def test_nd_state_machine_00140() -> None:
    """
    # Summary

    Verify the create-only scoping of `preflight_create`: an interface already present in ND, re-submitted under
    `merged` without a policy, is NOT treated as a create and therefore is NOT passed to `preflight_create`. This is
    the invariant behind issue #350's decision to validate only creates -- a `merged` re-apply (or update) may
    legitimately omit a policy that already exists on the switch.

    ## Test

    - Inventory already contains `loopback10`; proposed re-sends the same identifier-only item under `merged`
    - The item diffs as `no_diff`, so `items_to_create` is empty
    - `preflight_create` is recorded with an empty list and `manage_state` does not raise

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - NDStateMachine._manage_create_update_state()
    - NDBaseInterfaceOrchestrator.preflight_create()
    """
    spy = _ExistingLoopbackSpy(rest_send=_build_rest_send())
    module = _build_module(state="merged", check_mode=False, config=_CONFIG)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with does_not_raise():
        instance.manage_state()

    calls = instance.model_orchestrator._calls
    preflight_create_calls = [args for name, args in calls if name == "preflight_create"]
    assert preflight_create_calls == [[]]
    reconcile_calls = [args for name, args in calls if name == "reconcile_no_diff"]
    assert len(reconcile_calls) == 1
    assert [item.get_identifier_value() for item in reconcile_calls[0]] == [("192.168.12.151", "loopback10")]
    # No create was attempted (item already existed)
    assert "create" not in [name for name, _ in calls]
    assert "create_bulk" not in [name for name, _ in calls]


class _RaisingPreflightCreateSpy(_SpyLoopbackOrchestrator):
    """Spy whose `preflight_create` raises for any create item, to assert the error halts the run before mutation."""

    def preflight_create(self, model_instances) -> None:
        self._calls.append(("preflight_create", list(model_instances)))
        if model_instances:
            raise RuntimeError("Cannot create interface(s) without a policy")


def test_nd_state_machine_00150() -> None:
    """
    # Summary

    Verify a `preflight_create` failure propagates out of `manage_state` BEFORE any mutation, even outside check mode.
    This guards the seam: the guard is wired ahead of the create/update execution loops, so a policy-less create fails
    fast with no `create`/`create_bulk` side effect. The raw `RuntimeError` from the guard is normalized to
    `NDStateMachineError` so module entrypoints that catch only `NDStateMachineError` still route through `fail_json`
    (PR #362 review).

    ## Test

    - `state: merged`, `check_mode: False`, one new policy-less item
    - `preflight_create` raises `RuntimeError`, which `manage_state` re-raises as `NDStateMachineError`
    - The original `RuntimeError` is preserved as the exception `__cause__`
    - No `create`/`create_bulk` call is recorded (failed before the mutation loop)

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - NDStateMachine._manage_create_update_state()
    - NDBaseInterfaceOrchestrator.preflight_create()
    """
    spy = _RaisingPreflightCreateSpy(rest_send=_build_rest_send())
    module = _build_module(state="merged", check_mode=False, config=_CONFIG)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match=r"^Preflight failed: .*without a policy") as exc_info:
        instance.manage_state()

    assert isinstance(exc_info.value.__cause__, RuntimeError)

    names = [name for name, _ in instance.model_orchestrator._calls]
    assert "preflight_create" in names
    assert "prepare_mutations" not in names
    assert "create" not in names
    assert "create_bulk" not in names


def test_nd_state_machine_00160() -> None:
    """
    # Summary

    Verify a `preflight_create` failure leaves the module output unchanged: `changed` is `False` and `after` equals
    `before`, with no phantom item for the rejected create. Guards the PR #362 review finding where `self.existing`
    (aliased by `NDOutput` as `after`) was mutated before the policy guard ran, so a failed policy-less create
    reported `changed=True` and the never-created interface in `after`.

    ## Test

    - `state: merged`, `check_mode: False`, one new policy-less item; `preflight_create` raises `RuntimeError`
    - The error propagates from `manage_state` (normalized to `NDStateMachineError`)
    - `output.format()` reports `changed is False`, `before == []`, and `after == []` (no phantom item)

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - NDStateMachine._manage_create_update_state()
    - NDOutput.format()
    """
    spy = _RaisingPreflightCreateSpy(rest_send=_build_rest_send())
    module = _build_module(state="merged", check_mode=False, config=_CONFIG)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match=r"without a policy"):
        instance.manage_state()

    output = instance.output.format()
    assert output["changed"] is False
    assert output["before"] == []
    assert output["after"] == []


class _CapabilityFailingSpy(_SpyLoopbackOrchestrator):
    """Spy whose capability `preflight` raises, while `preflight_create` delegates to the real policy guard.

    Models the PR #362 review scenario: a policy-less create targeting a switch that fails capability preflight.
    The local-only policy guard must win, so the user sees the clearer `config_data.network_os.policy` error rather
    than a switch/capability error.
    """

    def preflight(self, model_instances) -> None:
        self._calls.append(("preflight", list(model_instances)))
        raise RuntimeError("capability preflight failed: switch not capable")

    def preflight_create(self, model_instances) -> None:
        self._calls.append(("preflight_create", list(model_instances)))
        LoopbackInterfaceOrchestrator.preflight_create(self, model_instances)


def test_policy_guard_precedes_capability_preflight() -> None:
    """
    # Summary

    Verify the local-only policy guard runs BEFORE the API-backed capability preflight, so a policy-less create
    surfaces the policy error even when capability preflight would also fail (PR #362 review finding: the guard
    was previously masked by switch resolution / `capableSwitches` failures that ran first).

    ## Test

    - `state: merged`, `check_mode: False`, one new policy-less item
    - Capability `preflight` is rigged to raise, and `preflight_create` is the real `base_interface` guard
    - The policy error (`without a policy`) propagates (normalized to `NDStateMachineError`), not the capability error
    - The recorded call order shows `preflight_create` first

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - NDBaseInterfaceOrchestrator.preflight_create()
    """
    spy = _CapabilityFailingSpy(rest_send=_build_rest_send())
    module = _build_module(state="merged", check_mode=False, config=_CONFIG)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match=r"without a policy"):
        instance.manage_state()

    names = [name for name, _ in instance.model_orchestrator._calls]
    assert names[0] == "preflight_create"
    assert "prepare_mutations" not in names


class _CapabilityOnlyFailingSpy(_SpyLoopbackOrchestrator):
    """Spy whose capability `preflight` raises while `preflight_create` is the record-only no-op inherited from
    `_SpyLoopbackOrchestrator`. Isolates the capability-preflight leg so a test can assert its bare `RuntimeError`
    is normalized to `NDStateMachineError` by `manage_state` -- the latent gap the PR #362 review wrap also closes.
    """

    def preflight(self, model_instances) -> None:
        self._calls.append(("preflight", list(model_instances)))
        raise RuntimeError("capability preflight failed: switch not capable")


def test_capability_preflight_runtime_error_is_normalized() -> None:
    """
    # Summary

    Verify a capability `preflight` failure is normalized to `NDStateMachineError` by `manage_state`, not left as a
    bare `RuntimeError`. Without this, nd_interface_svi and nd_interface_subinterface_managed/_unmanaged -- which catch
    only `NDStateMachineError` at their entrypoint -- would let a capability-preflight failure escape as an unhandled
    exception, bypassing `fail_json` and the structured before/after/changed output (PR #362 review, gmicol). The
    policy guard passes here (record-only spy) so the capability leg is the raising one, and no mutation runs.

    ## Test

    - `state: merged`, `check_mode: False`, one new item; `preflight_create` is the record-only no-op, capability
      `preflight` raises `RuntimeError`
    - `manage_state` re-raises as `NDStateMachineError` carrying the capability message, with the `RuntimeError` as
      `__cause__`
    - No `create`/`create_bulk` call is recorded (failed before the mutation loop)

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - NDBaseInterfaceOrchestrator.preflight()
    """
    spy = _CapabilityOnlyFailingSpy(rest_send=_build_rest_send())
    module = _build_module(state="merged", check_mode=False, config=_CONFIG)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match=r"^Preflight failed: capability preflight failed") as exc_info:
        instance.manage_state()

    assert isinstance(exc_info.value.__cause__, RuntimeError)

    names = [name for name, _ in instance.model_orchestrator._calls]
    assert "prepare_mutations" not in names
    assert "create" not in names
    assert "create_bulk" not in names


class _ExistingConfiguredLoopbackSpy(_SpyLoopbackOrchestrator):
    """Spy whose inventory contains loopback10 with a configured policy carrying a description.

    Used by the issue #410 tests: a proposed item that omits `description` is a removal-only change that
    `replaced`/`overridden` must classify as an update, while `merged` must leave it untouched.
    """

    def query_all(self, model_instance=None, **kwargs) -> ResponseType:
        return [
            {
                "switchIp": "192.168.12.151",
                "interfaceName": "loopback10",
                "interfaceType": "loopback",
                "configData": {
                    "networkOS": {
                        "networkOSType": "nx-os",
                        "policy": {
                            "policyType": "loopback",
                            "adminState": True,
                            "description": "stale description",
                        },
                    }
                },
            }
        ]


_REMOVAL_CONFIG = [
    {
        "switch_ip": "192.168.12.151",
        "interface_name": "loopback10",
        "config_data": {
            "network_os": {
                "network_os_type": "nx-os",
                "policy": {"policy_type": "loopback", "admin_state": True},
            }
        },
    }
]


def _loopback_wire(interface_name: str, description: str) -> dict:
    """Wire-shape loopback record for a spy `query_all` inventory, on switch 192.168.12.151."""
    return {
        "switchIp": "192.168.12.151",
        "interfaceName": interface_name,
        "interfaceType": "loopback",
        "configData": {
            "networkOS": {
                "networkOSType": "nx-os",
                "policy": {"policyType": "loopback", "adminState": True, "description": description},
            }
        },
    }


def _loopback_config(interface_name: str, description: str) -> dict:
    """Module `config` item for a loopback with a policy carrying `description`, on switch 192.168.12.151."""
    return {
        "switch_ip": "192.168.12.151",
        "interface_name": interface_name,
        "config_data": {"network_os": {"network_os_type": "nx-os", "policy": {"policy_type": "loopback", "admin_state": True, "description": description}}},
    }


def _description(instance: NDStateMachine, interface_name: str) -> str | None:
    """Return the policy description of `interface_name` in the state machine's `existing` collection, or None if absent."""
    item = instance.existing.get(("192.168.12.151", interface_name))
    if item is None:
        return None
    return item.config_data.network_os.policy.description


class _TwoExistingSpy(_SpyLoopbackOrchestrator):
    """Spy whose inventory holds loopback10 and loopback11, each with a stale description (issue #597 tests)."""

    def query_all(self, model_instance=None, **kwargs) -> ResponseType:
        return [_loopback_wire("loopback10", "stale 10"), _loopback_wire("loopback11", "stale 11")]


class _UnacceptedRemovalSpy(_TwoExistingSpy):
    """Spy whose `unaccepted_removals` names loopback11 as a removal the controller has not accepted."""

    def unaccepted_removals(self, model_instances):
        """Return the items named loopback11: the removal the controller has not accepted."""
        return [item for item in model_instances if item.interface_name == "loopback11"]


class _FailingBulkCreateSpy(_SpyLoopbackOrchestrator):
    """Spy whose `create_bulk` raises; `accepted_mutations` names the items in `_accepted_identifiers` as controller-accepted.

    The hook is overridden here so these tests never reach the interface implementation (which resolves switch IDs via
    `FabricContext`); the interface implementation is covered in test_base_interface.py.
    """

    def model_post_init(self, __context) -> None:
        super().model_post_init(__context)
        self._accepted_identifiers: set = set()  # pylint: disable=attribute-defined-outside-init

    def create_bulk(self, model_instances, **kwargs) -> ResponseType:
        self._calls.append(("create_bulk", list(model_instances)))
        raise RuntimeError("Bulk create failed: Request failed (400): Bad Request")

    def accepted_mutations(self, model_instances):
        """Return the items whose identifier is in `_accepted_identifiers`."""
        return [item for item in model_instances if item.get_identifier_value() in self._accepted_identifiers]


class _TrackedBulkCreateSpy(_FailingBulkCreateSpy):
    """Exercise typed bulk receipts through the ordinary tracked executor."""

    track_mutation_outcomes: ClassVar[bool] = True

    def model_post_init(self, __context) -> None:
        super().model_post_init(__context)
        self._initial_inventory: list[dict] = []
        self._bulk_result = MutationResult()
        self._bulk_error: MutationResultError | None = None
        self._delete_result: MutationResult | None = None

    def query_all(self, model_instance=None, **kwargs) -> ResponseType:
        return self._initial_inventory

    def create_bulk(self, model_instances, **kwargs) -> MutationResponseType:
        self._calls.append(("create_bulk", list(model_instances)))
        bulk_error = self._bulk_error
        if bulk_error is not None:
            raise bulk_error
        return self._bulk_result

    def delete_bulk(self, model_instances, **kwargs) -> MutationResponseType:
        self._calls.append(("delete_bulk", list(model_instances)))
        if self._delete_result is not None:
            return self._delete_result
        return MutationResult(tuple(MutationResourceOutcome(item.get_identifier_value(), MutationOutcome.SUCCEEDED) for item in model_instances))


class _NoBulkFailingCreateSpy(_SpyLoopbackOrchestrator):
    """Spy without bulk-create support whose individual `create` raises."""

    supports_bulk_create: ClassVar[bool] = False

    def create(self, model_instance, **kwargs) -> ResponseType:
        self._calls.append(("create", model_instance))
        raise RuntimeError("Create failed: Request failed (400): Bad Request")


class _SecondUpdateFailsSpy(_TwoExistingSpy):
    """Spy whose `update` succeeds for loopback10 and raises for loopback11."""

    def update(self, model_instance, **kwargs) -> ResponseType:
        self._calls.append(("update", model_instance))
        if model_instance.interface_name == "loopback11":
            raise RuntimeError("Update failed: Request failed (400): Bad Request")
        return {}


class _UpdateFailsSpy(_ExistingConfiguredLoopbackSpy):
    """Spy whose `update` always raises; inventory is loopback10 with 'stale description'."""

    def update(self, model_instance, **kwargs) -> ResponseType:
        self._calls.append(("update", model_instance))
        raise RuntimeError("Update failed: Request failed (400): Bad Request")


def test_replaced_update_forwards_previous_model() -> None:
    """
    # Summary

    Verify `replaced` state classifies a removal-only proposed item as an update (issue #410): the existing
    interface carries a policy `description` the proposed config omits, so `manage_state` must issue the
    `update` that resets it -- not silently classify the item `no_diff`.

    ## Test

    - Inventory contains `loopback10` with `admin_state` and a stale `description`; proposed re-sends the same
      identifier with `admin_state` only under `replaced`
    - An `update` call is recorded with the proposed (description-less) model
    - No create is recorded (the item already exists)

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - NDStateMachine._manage_create_update_state()
    - NDBaseModel.get_diff()
    """
    spy = _ExistingConfiguredLoopbackSpy(rest_send=_build_rest_send())
    module = _build_module(state="replaced", check_mode=False, config=_REMOVAL_CONFIG)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with does_not_raise():
        instance.manage_state()

    calls = instance.model_orchestrator._calls
    names = [name for name, _ in calls]
    assert "update" in names
    assert "create" not in names
    assert "create_bulk" not in names
    updated = [args for name, args in calls if name == "update"][0]
    assert updated.get_identifier_value() == ("192.168.12.151", "loopback10")
    assert updated.config_data.network_os.policy.description is None
    previous_model = instance.model_orchestrator._update_kwargs[0]["previous_model"]
    assert previous_model.config_data.network_os.policy.description == "stale description"


class _BulkConfiguredLoopbackSpy(_ExistingConfiguredLoopbackSpy):
    """Exercise the standalone state-machine bulk seam with two existing rows."""

    fail_name: str | None = None

    def query_all(self, model_instance=None, **kwargs) -> ResponseType:
        first = super().query_all(model_instance, **kwargs)[0]
        second = {**first, "interfaceName": "loopback11"}
        return [first, second]

    def prepare_bulk_description_update(self, model_instance, previous_model=None):
        assert previous_model is not None
        return {
            "interfaceName": model_instance.interface_name,
            "switchId": "S1",
            "configData": {"networkOS": {"policy": {"policyType": "loopback"}}},
        }

    def prepare_bulk_modify_context(self, model_instance, previous_model=None):
        self._calls.append(("bulk_context", model_instance.interface_name))

    def modify_bulk_prepared(self, payloads, *, payload_orchestrators=None, payload_models=None, payload_modes=None):
        names = [payload["interfaceName"] for payload in payloads]
        self._calls.append(("bulk_modify", names))
        assert payload_orchestrators == [self] * len(payloads)
        assert [model.interface_name for model in payload_models] == names
        assert payload_modes == ["description"] * len(payloads)
        rows = [
            {
                "name": f"S1~{name}",
                "status": "failed" if name == self.fail_name else "success",
            }
            for name in names
        ]
        response = {"RETURN_CODE": 207, "DATA": {"results": rows}}
        self.rest_send.response_current = response
        self.rest_send.add_response(response)
        if self.fail_name:
            raise RuntimeError("one update failed")
        return response["DATA"]


def _bulk_replacement_config():
    return [
        {
            "switch_ip": "192.168.12.151",
            "interface_name": name,
            "config_data": {
                "network_os": {
                    "network_os_type": "nx-os",
                    "policy": {
                        "policy_type": "loopback",
                        "admin_state": True,
                        "description": "updated description",
                    },
                }
            },
        }
        for name in ("loopback10", "loopback11")
    ]


def test_standalone_description_updates_use_one_bulk_request() -> None:
    spy = _BulkConfiguredLoopbackSpy(rest_send=_build_rest_send())
    machine = NDStateMachine(
        module=_build_module("replaced", False, _bulk_replacement_config()),
        model_orchestrator=spy,
    )

    machine.manage_state()

    assert [call for call in spy._calls if call[0] == "bulk_modify"] == [("bulk_modify", ["loopback10", "loopback11"])]
    assert not any(call[0] == "update" for call in spy._calls)
    assert len(machine.sent) == 2


def test_standalone_qualified_full_policy_updates_use_one_bulk_request() -> None:
    class FullPolicySpy(_BulkConfiguredLoopbackSpy):
        def prepare_bulk_description_update(self, model_instance, previous_model=None):
            return None

        def prepare_bulk_full_update(self, model_instance, previous_model=None):
            assert previous_model is not None
            return {
                "interfaceName": model_instance.interface_name,
                "switchId": "S1",
                "configData": {"networkOS": {"policy": {"policyType": "loopback"}}},
            }

        def modify_bulk_prepared(self, payloads, *, payload_orchestrators=None, payload_models=None, payload_modes=None):
            assert payload_orchestrators == [self] * len(payloads)
            assert [model.interface_name for model in payload_models] == ["loopback10", "loopback11"]
            assert payload_modes == ["full", "full"]
            self._calls.append(("bulk_modify", [payload["interfaceName"] for payload in payloads]))
            return {"results": [{"name": f"S1~{payload['interfaceName']}", "status": "success"} for payload in payloads]}

    spy = FullPolicySpy(rest_send=_build_rest_send())
    machine = NDStateMachine(
        module=_build_module("replaced", False, _bulk_replacement_config()),
        model_orchestrator=spy,
    )

    machine.manage_state()

    assert [call for call in spy._calls if call[0] == "bulk_modify"] == [("bulk_modify", ["loopback10", "loopback11"])]
    assert not any(call[0] == "update" for call in spy._calls)


def test_standalone_partial_bulk_reconciles_only_accepted_update() -> None:
    spy = _BulkConfiguredLoopbackSpy(rest_send=_build_rest_send())
    spy.fail_name = "loopback11"
    machine = NDStateMachine(
        module=_build_module("replaced", False, _bulk_replacement_config()),
        model_orchestrator=spy,
    )

    with pytest.raises(NDStateMachineError, match="one update failed"):
        machine.manage_state()

    assert {item.interface_name for item in machine.sent} == {"loopback10"}
    assert machine.existing.get(("192.168.12.151", "loopback10")).config_data.network_os.policy.description == "updated description"
    assert machine.existing.get(("192.168.12.151", "loopback11")).config_data.network_os.policy.description == "stale description"


class _AcceptedThenPreviewFailedSpy(_ExistingConfiguredLoopbackSpy):
    """Spy whose `update` records the PUT as accepted (`_accepted_post_write_model`) and then raises, as the port-channel member preview can."""

    def model_post_init(self, context) -> None:
        super().model_post_init(context)
        self._accepted_post_write_model = None

    def update(self, model_instance, **_kwargs):
        self._accepted_post_write_model = model_instance
        raise RuntimeError("member preview failed after accepted PUT")


def test_standalone_post_write_failure_retains_accepted_update_in_after() -> None:
    """A later preview failure must not replace an accepted PUT with old state."""

    spy = _AcceptedThenPreviewFailedSpy(rest_send=_build_rest_send())
    machine = NDStateMachine(module=_build_module("replaced", False, _bulk_replacement_config()[:1]), model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match="member preview failed after accepted PUT"):
        machine.manage_state()

    assert {item.interface_name for item in machine.sent} == {"loopback10"}
    assert machine.existing.get(("192.168.12.151", "loopback10")).config_data.network_os.policy.description == "updated description"


def test_nd_state_machine_00200() -> None:
    """
    # Summary

    Verify `merged` state still classifies the same removal-only proposed item as `no_diff`: omitted fields mean
    "leave untouched" under `merged`, so the issue #410 reverse pass must not fire on the `exclude_unset=True` path.

    ## Test

    - The identical inventory/config pair from `test_nd_state_machine_00190`, under `merged`
    - No mutation is recorded (only the preflights run)

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - NDStateMachine._manage_create_update_state()
    - NDBaseModel.get_diff()
    """
    spy = _ExistingConfiguredLoopbackSpy(rest_send=_build_rest_send())
    module = _build_module(state="merged", check_mode=False, config=_REMOVAL_CONFIG)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with does_not_raise():
        instance.manage_state()

    names = [name for name, _ in instance.model_orchestrator._calls]
    assert names == ["preflight_create", "preflight", "prepare_mutations", "reconcile_no_diff"]


def test_nd_state_machine_00205() -> None:
    """Check mode previews unchanged deploy state without mutating it."""

    spy = _ExistingConfiguredLoopbackSpy(rest_send=_build_rest_send())
    module = _build_module(state="merged", check_mode=True, config=_REMOVAL_CONFIG)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with does_not_raise():
        instance.manage_state()

    names = [name for name, _ in instance.model_orchestrator._calls]
    assert names == ["preflight_create", "preflight", "prepare_mutations", "reconcile_no_diff"]
    assert instance.output.format()["changed"] is False


@pytest.mark.parametrize("check_mode", [False, True])
def test_nd_state_machine_00206(check_mode: bool) -> None:
    """Pending deployment on unchanged intent reports changed in normal and check mode."""

    spy = _ExistingConfiguredLoopbackSpy(rest_send=_build_rest_send())
    spy._reconcile_no_diff_changed = True
    module = _build_module(state="merged", check_mode=check_mode, config=_REMOVAL_CONFIG)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with does_not_raise():
        instance.manage_state()

    assert instance.output.format()["changed"] is True
    assert [name for name, _ in spy._calls] == [
        "preflight_create",
        "preflight",
        "prepare_mutations",
        "reconcile_no_diff",
    ]


def test_nd_state_machine_00207() -> None:
    """A failed no-diff preview restores the execution baseline in failure output."""

    spy = _ExistingConfiguredLoopbackSpy(rest_send=_build_rest_send())
    spy._reconcile_no_diff_error = RuntimeError("contradictory preview")
    config = [
        {
            "switch_ip": "192.168.12.151",
            "interface_name": "loopback10",
            "config_data": {
                "network_os": {
                    "network_os_type": "nx-os",
                    "policy": {
                        "policy_type": "loopback",
                        "admin_state": True,
                        "description": "stale description",
                    },
                }
            },
        },
        {
            "switch_ip": "192.168.12.151",
            "interface_name": "loopback20",
            "config_data": {
                "network_os": {
                    "network_os_type": "nx-os",
                    "policy": {"policy_type": "loopback", "admin_state": True},
                }
            },
        },
    ]
    module = _build_module(state="merged", check_mode=False, config=config)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match="contradictory preview"):
        instance.manage_state()

    output = instance.output.format()
    assert output["changed"] is False
    assert [item["interface_name"] for item in output["after"]] == ["loopback10"]
    assert "create_bulk" not in [name for name, _ in spy._calls]


def test_nd_state_machine_00210() -> None:
    """
    # Summary

    Verify `overridden` state classifies the removal-only proposed item as an update too (its update-classification
    phase shares `_manage_create_update_state` with `replaced`), and does not delete the surviving item.

    ## Test

    - The identical inventory/config pair from `test_nd_state_machine_00190`, under `overridden`
    - An `update` call is recorded; no delete is recorded (the identifier is still proposed)

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - NDStateMachine._manage_create_update_state()
    - NDStateMachine._manage_override_deletions()
    """
    spy = _ExistingConfiguredLoopbackSpy(rest_send=_build_rest_send())
    module = _build_module(state="overridden", check_mode=False, config=_REMOVAL_CONFIG)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with does_not_raise():
        instance.manage_state()

    names = [name for name, _ in instance.model_orchestrator._calls]
    assert "update" in names
    assert "delete" not in names
    assert "delete_bulk" not in names


class _RaisingPrepareMutationsSpy(_SpyLoopbackOrchestrator):
    """Spy whose prerequisite mutation hook raises after both preflight hooks succeed."""

    def prepare_mutations(self, existing, proposed, check_mode=False) -> None:
        self._calls.append(("prepare_mutations", check_mode))
        raise RuntimeError("source-group detach failed")


def test_nd_state_machine_00220() -> None:
    """Classify a failed prerequisite mutation separately from preflight validation."""
    spy = _RaisingPrepareMutationsSpy(rest_send=_build_rest_send())
    module = _build_module(state="merged", check_mode=False, config=_CONFIG)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match=r"^Failed to prepare mutations: source-group detach failed$") as exc_info:
        instance.manage_state()

    assert isinstance(exc_info.value.__cause__, RuntimeError)
    names = [name for name, _ in instance.model_orchestrator._calls]
    assert names == ["preflight_create", "preflight", "prepare_mutations"]
    assert "create" not in names
    assert "create_bulk" not in names


_NORMALIZED_PREPARE_ERROR = NDStateMachineError("already normalized")


class _NormalizedPrepareMutationsErrorSpy(_SpyLoopbackOrchestrator):
    """Spy whose prerequisite mutation hook raises an already-normalized state-machine error."""

    def prepare_mutations(self, existing, proposed, check_mode=False) -> None:
        self._calls.append(("prepare_mutations", check_mode))
        raise _NORMALIZED_PREPARE_ERROR


def test_nd_state_machine_00230() -> None:
    """Do not relabel an NDStateMachineError raised by mutation preparation."""
    spy = _NormalizedPrepareMutationsErrorSpy(rest_send=_build_rest_send())
    module = _build_module(state="merged", check_mode=False, config=_CONFIG)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match=r"^already normalized$") as exc_info:
        instance.manage_state()

    assert exc_info.value is _NORMALIZED_PREPARE_ERROR
    names = [name for name, _ in instance.model_orchestrator._calls]
    assert names == ["preflight_create", "preflight", "prepare_mutations"]
    assert "create" not in names
    assert "create_bulk" not in names


def test_nd_state_machine_00240() -> None:
    """
    # Summary

    Verify `manage_state` calls `preflight_delete` for `deleted` state in check mode, ahead of the check-mode gate that skips
    the delete mutation (PR #550 review), so delete-specific guards surface in a dry run.

    ## Test

    - `state: deleted`, `check_mode: True`, one proposed interface; the inventory is empty
    - `preflight_delete` is recorded exactly once, with the exact absent requested item
    - The exact absent request is passed to deploy-recovery reconciliation in check mode
    - No delete mutation is recorded

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - NDStateMachine._manage_delete_state()
    - NDBaseOrchestrator.preflight_delete()
    """
    instance = _build_state_machine(state="deleted", check_mode=True, config=_CONFIG)

    with does_not_raise():
        instance.manage_state()

    calls = instance.model_orchestrator._calls
    assert [name for name, _ in calls] == [
        "preflight_delete",
        "reconcile_absent_deletes",
    ]
    assert [item.get_identifier_value() for item in calls[0][1]] == [("192.168.12.151", "loopback10")]
    assert [item.get_identifier_value() for item in calls[1][1]] == [("192.168.12.151", "loopback10")]


@pytest.mark.parametrize("check_mode", [False, True])
def test_nd_state_machine_00175(check_mode: bool) -> None:
    """An absent explicit delete can recover pending deployment in either mode."""

    spy = _SpyLoopbackOrchestrator(rest_send=_build_rest_send())
    spy._reconcile_absent_delete_changed = True
    module = _build_module(state="deleted", check_mode=check_mode, config=_CONFIG)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with does_not_raise():
        instance.manage_state()

    assert instance.output.format()["changed"] is True
    assert [name for name, _ in spy._calls] == [
        "preflight_delete",
        "reconcile_absent_deletes",
    ]


def test_nd_state_machine_00250() -> None:
    """
    # Summary

    Verify the fabric-wide `overridden` delete set is NOT routed through `preflight_delete`: ethernet's `delete_bulk` skips
    port-channel members silently there, so the explicit-delete refusal must not fire on convergence.

    ## Test

    - `state: overridden`, `check_mode: True`, one proposed interface
    - `preflight_create` and `preflight` are recorded; `preflight_delete` is not

    ## Classes and Methods

    - NDStateMachine.manage_state()
    - NDStateMachine._manage_override_deletions()
    """
    instance = _build_state_machine(state="overridden", check_mode=True, config=_CONFIG)

    with does_not_raise():
        instance.manage_state()

    names = [name for name, _ in instance.model_orchestrator._calls]
    assert "preflight_delete" not in names
    assert names[:2] == ["preflight_create", "preflight"]


class _RaisingDeletePreflightSpy(_SpyLoopbackOrchestrator):
    """Spy whose `preflight_delete` raises, to assert the error is normalized and halts the run before any delete."""

    def preflight_delete(self, model_instances) -> None:
        self._calls.append(("preflight_delete", list(model_instances)))
        raise RuntimeError("Interface Ethernet1/7 is a member of port-channel 10")


def test_nd_state_machine_00260() -> None:
    """
    # Summary

    Verify a `preflight_delete` failure propagates as `NDStateMachineError` (same normalization as the create/update preflights)
    and no delete mutation is attempted, in normal mode.

    ## Test

    - `state: deleted`, `check_mode: False`; `preflight_delete` raises `RuntimeError`
    - `manage_state` raises `NDStateMachineError` matching `Preflight failed`
    - `delete_bulk` / `delete` are not recorded

    ## Classes and Methods

    - NDStateMachine._manage_delete_state()
    """
    spy = _RaisingDeletePreflightSpy(rest_send=_build_rest_send())
    module = _build_module(state="deleted", check_mode=False, config=_CONFIG)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(
        NDStateMachineError,
        match=r"Preflight failed: Interface Ethernet1/7 is a member of port-channel 10",
    ):
        instance.manage_state()

    names = [name for name, _ in spy._calls]
    assert names == ["preflight_delete"]


# =============================================================================
# Issue #597: a failed create/update must not appear in `after`, `sent`, or `changed`
# =============================================================================


def test_nd_state_machine_00300() -> None:
    """
    # Summary

    Verify a failed bulk create leaves `after` equal to `before`, `changed` false and `sent` empty (issue #597): the classification
    loop no longer mutates `existing`, and nothing is applied when the orchestrator reports no accepted items.

    ## Test

    - `state: merged`, inventory empty, one proposed loopback; `create_bulk` raises; `accepted_mutations` returns `[]`
    - `manage_state` raises `NDStateMachineError` mentioning `Failed to create in bulk`
    - `existing` is empty, `sent` is empty, `output.format()["changed"]` is False and `["after"] == []`

    ## Classes and Methods

    - NDStateMachine._manage_create_update_state()
    - NDStateMachine._create_bulk_deferred()
    """
    spy = _FailingBulkCreateSpy(rest_send=_build_rest_send())
    module = _build_module(state="merged", check_mode=False, config=[_loopback_config("loopback10", "new")])
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match=r"Failed to create in bulk"):
        instance.manage_state()

    assert len(instance.existing) == 0
    assert len(instance.sent) == 0
    output = instance.output.format()
    assert output["changed"] is False
    assert output["after"] == []
    assert output["before"] == []


def test_nd_state_machine_00310() -> None:
    """
    # Summary

    Verify a failed bulk create applies only the subset the orchestrator reports as accepted (issue #597, mixed 207): the accepted
    item is in `after` and `sent`, the rejected one is not, and `changed` is true.

    ## Test

    - `state: merged`, inventory empty, two proposed loopbacks; `create_bulk` raises; `accepted_mutations` names loopback10 only
    - `manage_state` raises `NDStateMachineError`
    - `existing` holds loopback10 only; `sent` holds loopback10 only; `changed` is True

    ## Classes and Methods

    - NDStateMachine._create_bulk_deferred()
    - NDStateMachine._apply_accepted()
    """
    spy = _FailingBulkCreateSpy(rest_send=_build_rest_send())
    spy._accepted_identifiers = {("192.168.12.151", "loopback10")}  # pylint: disable=attribute-defined-outside-init
    config = [_loopback_config("loopback10", "new 10"), _loopback_config("loopback11", "new 11")]
    module = _build_module(state="merged", check_mode=False, config=config)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match=r"Failed to create in bulk"):
        instance.manage_state()

    assert _description(instance, "loopback10") == "new 10"
    assert _description(instance, "loopback11") is None
    assert [item.interface_name for item in instance.sent] == ["loopback10"]
    assert instance.output.format()["changed"] is True


_TRACKED_CREATE_A = ("192.168.12.151", "loopback10")
_TRACKED_CREATE_B = ("192.168.12.151", "loopback11")


@pytest.fixture
def tracked_create_case():
    spy = _TrackedBulkCreateSpy(rest_send=_build_rest_send())
    config = [_loopback_config("loopback10", "new 10"), _loopback_config("loopback11", "new 11")]
    module = _build_module(state="merged", check_mode=False, config=config)
    return spy, module


def _mixed_bulk_create_receipt() -> MutationResult:
    return MutationResult(
        (
            MutationResourceOutcome(_TRACKED_CREATE_A, MutationOutcome.SUCCEEDED),
            MutationResourceOutcome(_TRACKED_CREATE_B, MutationOutcome.FAILED, messages=("second create rejected",)),
        )
    )


@pytest.mark.parametrize("ignore_errors", [False, True])
def test_tracked_bulk_create_returned_partial_receipt_applies_only_success(tracked_create_case, ignore_errors):
    """A typed rejection stops subsequent override removals unless errors are ignored."""
    spy, module = tracked_create_case
    spy._initial_inventory = [_loopback_wire("loopback99", "remove during override")]
    spy._bulk_result = _mixed_bulk_create_receipt()
    module.params.update(state="overridden", ignore_errors=ignore_errors)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    if ignore_errors:
        instance.manage_state()
    else:
        with pytest.raises(NDStateMachineError, match="Failed to create in bulk"):
            instance.manage_state()

    writes = [name for name, _ in spy._calls if name in {"create_bulk", "delete_bulk"}]
    assert writes == (["create_bulk", "delete_bulk"] if ignore_errors else ["create_bulk"])
    assert list(instance.sent.keys()) == [_TRACKED_CREATE_A]
    assert instance.existing.get(_TRACKED_CREATE_B) is None
    output = instance.output.format()
    assert output["changed"] is True
    assert {item["interface_name"] for item in output["after"]} == ({"loopback10"} if ignore_errors else {"loopback10", "loopback99"})
    assert [record["outcome"] for record in output["action_results"] if record["operation"] == "create"] == ["succeeded", "failed"]


def test_tracked_bulk_create_typed_exception_does_not_reapply_accepted_item(tracked_create_case, monkeypatch):
    """The standard acceptance hook may report the same item as a typed error."""
    spy, module = tracked_create_case
    recovered = LoopbackInterfaceModel.from_config(_loopback_config("loopback10", "accepted readback"))
    monkeypatch.setattr(_TrackedBulkCreateSpy, "accepted_mutations", lambda _self, _items: [recovered])
    spy._bulk_error = MutationResultError("second create rejected by controller", _mixed_bulk_create_receipt())
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match="second create rejected by controller"):
        instance.manage_state()

    assert list(instance.sent.keys()) == [_TRACKED_CREATE_A]
    assert list(instance.existing.keys()) == [_TRACKED_CREATE_A]
    assert _description(instance, "loopback10") == "accepted readback"
    output = instance.output.format()
    assert output["changed"] is True
    assert [item["interface_name"] for item in output["after"]] == ["loopback10"]


def test_tracked_bulk_create_untyped_exception_retains_hook_evidence(tracked_create_case, monkeypatch):
    """Keep accepted resources from the legacy hook when another outcome is unknown."""
    spy, module = tracked_create_case
    spy._accepted_identifiers = {_TRACKED_CREATE_A}
    spy.rest_send.sender.raise_method = "commit"
    spy.rest_send.sender.raise_exception = RuntimeError("bulk create response lost")

    def create_bulk(self, _model_instances, **_kwargs):
        return self._request(path="/api/v1/manage/fabrics/fabric_1/interfaces", verb=HttpVerbEnum.POST)

    monkeypatch.setattr(_TrackedBulkCreateSpy, "create_bulk", create_bulk)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match="bulk create response lost"):
        instance.manage_state()

    assert list(instance.sent.keys()) == [_TRACKED_CREATE_A]
    assert list(instance.existing.keys()) == [_TRACKED_CREATE_A]
    output = instance.output.format()
    assert output["changed"] is True
    assert output["may_have_changed"] is True
    assert output["after_status"] == "unknown"
    assert output["unknown_identifiers"] == [_TRACKED_CREATE_B]
    assert "after" not in output and "diff" not in output


def test_tracked_bulk_create_keeps_success_with_unknown_snapshot_out_of_confirmed_state(tracked_create_case):
    """Acknowledgement of a write does not prove every field of its desired model."""
    spy, module = tracked_create_case
    spy._bulk_result = MutationResult(
        (
            MutationResourceOutcome(_TRACKED_CREATE_A, MutationOutcome.SUCCEEDED, after_known=False),
            MutationResourceOutcome(_TRACKED_CREATE_B, MutationOutcome.SUCCEEDED),
        )
    )
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    instance.manage_state()

    assert list(instance.sent.keys()) == [_TRACKED_CREATE_B]
    assert list(instance.existing.keys()) == [_TRACKED_CREATE_B]
    output = instance.output.format()
    assert output["changed"] is True
    assert output["after_status"] == "unknown"
    assert output["unknown_identifiers"] == [_TRACKED_CREATE_A]
    assert "after" not in output and "diff" not in output


def test_tracked_bulk_delete_applies_only_confirmed_removal(tracked_create_case):
    spy, module = tracked_create_case
    spy._initial_inventory = [_loopback_wire("loopback10", "first"), _loopback_wire("loopback11", "second")]
    spy._delete_result = _mixed_bulk_create_receipt()
    module.params["state"] = "deleted"
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match="Failed to delete in bulk"):
        instance.manage_state()

    assert list(instance.removed.keys()) == [_TRACKED_CREATE_A]
    assert list(instance.existing.keys()) == [_TRACKED_CREATE_B]
    output = instance.output.format()
    assert output["changed"] is True
    assert [item["interface_name"] for item in output["after"]] == ["loopback11"]


def test_nd_state_machine_00320() -> None:
    """
    # Summary

    Verify individual updates apply one at a time (issue #597): when the second of two updates fails, the first is in `after` and
    `sent` and the second keeps its existing values.

    ## Test

    - `state: replaced`, inventory loopback10/loopback11 with stale descriptions; both proposed with new descriptions
    - `update` succeeds for loopback10 and raises for loopback11
    - `manage_state` raises `NDStateMachineError` naming loopback11
    - loopback10 shows the new description, loopback11 the stale one; `sent` holds loopback10 only; `changed` is True

    ## Classes and Methods

    - NDStateMachine._manage_create_update_state()
    - NDStateMachine._execute_operation()
    """
    spy = _SecondUpdateFailsSpy(rest_send=_build_rest_send())
    config = [_loopback_config("loopback10", "new 10"), _loopback_config("loopback11", "new 11")]
    module = _build_module(state="replaced", check_mode=False, config=config)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match=r"Failed to update \('192.168.12.151', 'loopback11'\)"):
        instance.manage_state()

    assert _description(instance, "loopback10") == "new 10"
    assert _description(instance, "loopback11") == "stale 11"
    assert [item.interface_name for item in instance.sent] == ["loopback10"]
    assert instance.output.format()["changed"] is True


def test_nd_state_machine_00325() -> None:
    """
    # Summary

    Verify a failed individual create (orchestrator without bulk support) is not applied to `after` (issue #597).

    ## Test

    - `state: merged`, inventory empty, one proposed loopback; `supports_bulk_create` is False and `create` raises
    - `manage_state` raises `NDStateMachineError` mentioning `Failed to create`
    - `existing` and `sent` are empty; `changed` is False

    ## Classes and Methods

    - NDStateMachine._manage_create_update_state()
    """
    spy = _NoBulkFailingCreateSpy(rest_send=_build_rest_send())
    module = _build_module(state="merged", check_mode=False, config=[_loopback_config("loopback10", "new")])
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match=r"Failed to create \('192.168.12.151', 'loopback10'\)"):
        instance.manage_state()

    assert len(instance.existing) == 0
    assert len(instance.sent) == 0
    assert instance.output.format()["changed"] is False


def test_nd_state_machine_00330() -> None:
    """
    # Summary

    Verify `ignore_errors: true` follows the same contract as a failed run (issue #597): a swallowed bulk-create failure raises
    nothing, and the items are absent from `after` and `sent`.

    ## Test

    - `state: merged`, `ignore_errors: True`, inventory empty, one proposed loopback; `create_bulk` raises
    - `manage_state` does not raise
    - `existing` and `sent` are empty; `changed` is False

    ## Classes and Methods

    - NDStateMachine._execute_operation()
    - NDStateMachine._create_bulk_deferred()
    """
    spy = _FailingBulkCreateSpy(rest_send=_build_rest_send())
    module = _build_module(state="merged", check_mode=False, config=[_loopback_config("loopback10", "new")])
    module.params["ignore_errors"] = True
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with does_not_raise():
        instance.manage_state()

    assert len(instance.existing) == 0
    assert len(instance.sent) == 0
    assert instance.output.format()["changed"] is False


def test_nd_state_machine_00340() -> None:
    """
    # Summary

    Verify a merged-state update merges into a deep copy (issue #597): when the PUT fails, the existing object still carries its
    original values, while the item handed to `update` carries the merged values.

    ## Test

    - `state: merged`, inventory loopback10 with 'stale description'; proposed loopback10 with description 'fresh'
    - `update` raises
    - The `update` call received description 'fresh'; `existing` still shows 'stale description'; `changed` is False

    ## Classes and Methods

    - NDStateMachine._manage_create_update_state()
    - NDBaseModel.merge()
    """
    spy = _UpdateFailsSpy(rest_send=_build_rest_send())
    module = _build_module(state="merged", check_mode=False, config=[_loopback_config("loopback10", "fresh")])
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match=r"Failed to update"):
        instance.manage_state()

    updated = [args for name, args in spy._calls if name == "update"][0]
    assert updated.config_data.network_os.policy.description == "fresh"
    assert _description(instance, "loopback10") == "stale description"
    assert instance.output.format()["changed"] is False


def test_nd_state_machine_00350() -> None:
    """
    # Summary

    Verify check mode still reports every proposed mutation in `after` with `changed: true` after the deferral (issue #597
    regression guard): a dry run sends nothing, so every operation counts as accepted intent.

    ## Test

    - `state: merged`, `check_mode: True`, inventory loopback10 'stale description'; proposed loopback10 'fresh' and new loopback11
    - `manage_state` does not raise and records no `update`/`create_bulk` call
    - `existing` shows loopback10 'fresh' and loopback11 present; `sent` holds both; `changed` is True

    ## Classes and Methods

    - NDStateMachine._execute_operation()
    - NDStateMachine._apply_accepted()
    """
    spy = _ExistingConfiguredLoopbackSpy(rest_send=_build_rest_send())
    config = [_loopback_config("loopback10", "fresh"), _loopback_config("loopback11", "new 11")]
    module = _build_module(state="merged", check_mode=True, config=config)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with does_not_raise():
        instance.manage_state()

    names = [name for name, _ in spy._calls]
    assert "update" not in names
    assert "create_bulk" not in names
    assert _description(instance, "loopback10") == "fresh"
    assert _description(instance, "loopback11") == "new 11"
    assert sorted(item.interface_name for item in instance.sent) == ["loopback10", "loopback11"]
    assert instance.output.format()["changed"] is True


def test_nd_state_machine_00370() -> None:
    """
    # Summary

    Verify `reconcile_after_failure` restores an unaccepted removal to `after` from `before` and drops it from `removed`, and is
    idempotent (issue #597 delete side).

    ## Test

    - `state: deleted`, inventory loopback10/loopback11, both proposed; `delete_bulk` records (interface delete only queues)
    - After `manage_state`, `existing` is empty and `removed` holds both
    - `unaccepted_removals` names loopback11; `reconcile_after_failure` restores it with its `before` values; `removed` keeps loopback10
    - `changed` is True (loopback10 is gone); a second call changes nothing

    ## Classes and Methods

    - NDStateMachine.reconcile_after_failure()
    - NDStateMachine._delete_items()
    """
    spy = _UnacceptedRemovalSpy(rest_send=_build_rest_send())
    config = [{"switch_ip": "192.168.12.151", "interface_name": "loopback10"}, {"switch_ip": "192.168.12.151", "interface_name": "loopback11"}]
    module = _build_module(state="deleted", check_mode=False, config=config)
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with does_not_raise():
        instance.manage_state()
    assert len(instance.existing) == 0
    assert sorted(item.interface_name for item in instance.removed) == ["loopback10", "loopback11"]

    with does_not_raise():
        instance.reconcile_after_failure()

    assert [item.interface_name for item in instance.existing] == ["loopback11"]
    assert _description(instance, "loopback11") == "stale 11"
    assert instance.existing.get(("192.168.12.151", "loopback11")) is not instance.before.get(("192.168.12.151", "loopback11"))
    assert [item.interface_name for item in instance.removed] == ["loopback10"]
    output = instance.output.format()
    assert output["changed"] is True
    assert [item["interface_name"] for item in output["after"]] == ["loopback11"]

    with does_not_raise():
        instance.reconcile_after_failure()
    assert [item.interface_name for item in instance.existing] == ["loopback11"]
    assert [item.interface_name for item in instance.removed] == ["loopback10"]


def test_nd_state_machine_00375() -> None:
    """
    # Summary

    Verify `reconcile_after_failure` is a no-op when the orchestrator reports every removal accepted (the interface override with empty
    delete-side queues) and when nothing was removed.

    ## Test

    - `state: deleted` with the two-item inventory and the plain spy (the interface `unaccepted_removals` override with empty delete-side
      queues): after `manage_state`, `reconcile_after_failure` leaves `existing` empty and `removed` with both items
    - `state: merged` with an empty inventory: `reconcile_after_failure` before any mutation does not raise

    ## Classes and Methods

    - NDStateMachine.reconcile_after_failure()
    - NDBaseInterfaceOrchestrator.unaccepted_removals()
    """
    spy = _TwoExistingSpy(rest_send=_build_rest_send())
    config = [{"switch_ip": "192.168.12.151", "interface_name": "loopback10"}, {"switch_ip": "192.168.12.151", "interface_name": "loopback11"}]
    module = _build_module(state="deleted", check_mode=False, config=config)
    instance = NDStateMachine(module=module, model_orchestrator=spy)
    instance.manage_state()

    with does_not_raise():
        instance.reconcile_after_failure()
    assert len(instance.existing) == 0
    assert len(instance.removed) == 2

    fresh = _build_state_machine(state="merged", check_mode=False, config=_CONFIG)
    with does_not_raise():
        fresh.reconcile_after_failure()
    assert len(fresh.existing) == 0


class _SecondDeleteFailsSpy(_TwoExistingSpy):
    """Spy without bulk-delete support whose synchronous per-item `delete` succeeds for loopback10 and raises for loopback11."""

    supports_bulk_delete: ClassVar[bool] = False

    def delete(self, model_instance, **kwargs) -> None:
        self._calls.append(("delete", model_instance))
        if model_instance.interface_name == "loopback11":
            raise RuntimeError("Delete failed: Request failed (500): Internal Server Error")


def _two_loopback_delete_config() -> list[dict]:
    """Identifier-only `deleted` config for loopback10 then loopback11 on switch 192.168.12.151."""
    return [{"switch_ip": "192.168.12.151", "interface_name": "loopback10"}, {"switch_ip": "192.168.12.151", "interface_name": "loopback11"}]


def test_nd_state_machine_00380() -> None:
    """
    # Summary

    Verify a per-item delete failure applies the removals accepted before it (issue #597, final review): loopback10 was deleted on
    the controller, so it leaves `after` and joins `removed`; loopback11 failed, so it stays in `after` and is not reported removed.

    ## Test

    - `state: deleted`, inventory loopback10/loopback11, both proposed; no bulk delete; `delete` raises for loopback11
    - `manage_state` raises `NDStateMachineError` naming loopback11
    - `removed` holds loopback10 only; `existing` holds loopback11 only; `changed` is True

    ## Classes and Methods

    - NDStateMachine._delete_items()
    - NDStateMachine._apply_removed()
    """
    spy = _SecondDeleteFailsSpy(rest_send=_build_rest_send())
    module = _build_module(state="deleted", check_mode=False, config=_two_loopback_delete_config())
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match=r"Failed to delete \('192.168.12.151', 'loopback11'\)"):
        instance.manage_state()

    assert [item.interface_name for item in instance.removed] == ["loopback10"]
    assert [item.interface_name for item in instance.existing] == ["loopback11"]
    assert instance.output.format()["changed"] is True


def test_nd_state_machine_00385() -> None:
    """
    # Summary

    Verify a per-item delete failure swallowed by `ignore_errors` is not recorded as removed (issue #597, final review): only the
    accepted loopback10 removal is applied.

    ## Test

    - Same spy and config as 00380, with `ignore_errors` true
    - `manage_state` does not raise
    - `removed` holds loopback10 only; `existing` holds loopback11 only

    ## Classes and Methods

    - NDStateMachine._delete_items()
    - NDStateMachine._apply_removed()
    """
    spy = _SecondDeleteFailsSpy(rest_send=_build_rest_send())
    module = _build_module(state="deleted", check_mode=False, config=_two_loopback_delete_config())
    module.params["ignore_errors"] = True
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with does_not_raise():
        instance.manage_state()

    assert [item.interface_name for item in instance.removed] == ["loopback10"]
    assert [item.interface_name for item in instance.existing] == ["loopback11"]


class _ExplodingHookBulkCreateSpy(_FailingBulkCreateSpy):
    """Spy whose `create_bulk` raises and whose `accepted_mutations` hook raises as well."""

    def accepted_mutations(self, model_instances):
        """Raise, simulating a defective orchestrator hook on the failure path."""
        raise ValueError("hook exploded")


def test_nd_state_machine_00390() -> None:
    """
    # Summary

    Verify a failing `accepted_mutations` hook never replaces the original bulk-create error: the state machine logs the hook failure,
    treats nothing as accepted, and re-raises the create error.

    ## Test

    - `state: merged`, inventory empty, one proposed loopback; `create_bulk` raises; `accepted_mutations` raises `ValueError`
    - `manage_state` raises `NDStateMachineError` matching `Failed to create in bulk` (not `ValueError`)
    - `existing` stays empty

    ## Classes and Methods

    - NDStateMachine._create_bulk_deferred()
    - NDStateMachine._hook_result()
    """
    spy = _ExplodingHookBulkCreateSpy(rest_send=_build_rest_send())
    module = _build_module(state="merged", check_mode=False, config=[_loopback_config("loopback10", "new 10")])
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with pytest.raises(NDStateMachineError, match=r"Failed to create in bulk"):
        instance.manage_state()

    assert len(instance.existing) == 0


class _AllUnacceptedRemovalSpy(_TwoExistingSpy):
    """Spy whose `unaccepted_removals` names every removal as not accepted by the controller."""

    def unaccepted_removals(self, model_instances):
        """Return every submitted item: no removal was accepted."""
        return list(model_instances)


def test_nd_state_machine_00395() -> None:
    """
    # Summary

    Verify `reconcile_after_failure` restores every removal when none was accepted: `after` matches `before`, nothing is reported
    removed, and `changed` is false (issue #597 delete side).

    ## Test

    - `state: deleted`, inventory loopback10/loopback11, both proposed; `unaccepted_removals` returns all its input
    - After `manage_state` and `reconcile_after_failure`, `existing` identifiers equal `before` identifiers
    - `removed` is empty; `changed` is False

    ## Classes and Methods

    - NDStateMachine.reconcile_after_failure()
    """
    spy = _AllUnacceptedRemovalSpy(rest_send=_build_rest_send())
    module = _build_module(state="deleted", check_mode=False, config=_two_loopback_delete_config())
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with does_not_raise():
        instance.manage_state()
        instance.reconcile_after_failure()

    assert sorted(item.get_identifier_value() for item in instance.existing) == sorted(item.get_identifier_value() for item in instance.before)
    assert len(instance.existing) == 2
    assert len(instance.removed) == 0
    assert instance.output.format()["changed"] is False


class _ExplodingRemovalHookSpy(_TwoExistingSpy):
    """Spy whose `delete_bulk` records (the interface delete only queues) and whose `unaccepted_removals` hook raises."""

    def unaccepted_removals(self, model_instances):
        """Raise, simulating a defective orchestrator hook on the delete-side failure path."""
        raise ValueError("hook exploded")


def test_nd_state_machine_00400() -> None:
    """
    # Summary

    Verify `reconcile_after_failure` restores every recorded removal when the `unaccepted_removals` hook raises: with the hook's answer
    unknown, no removal may be reported as done, so `after` matches `before`, nothing is reported removed, `changed` is false, and the
    hook failure never propagates (issue #597, review finding: an unsent delete must not be reported as completed).

    ## Test

    - `state: deleted`, inventory loopback10/loopback11, both proposed; `delete_bulk` records (nothing is sent); `unaccepted_removals`
      raises `ValueError`
    - After `manage_state`, `existing` is empty and `removed` holds both (the pre-reconcile picture)
    - `reconcile_after_failure` does not raise; `existing` identifiers equal `before` identifiers; `removed` is empty; `changed` is False
    - A second call changes nothing

    ## Classes and Methods

    - NDStateMachine.reconcile_after_failure()
    - NDStateMachine._hook_result()
    """
    spy = _ExplodingRemovalHookSpy(rest_send=_build_rest_send())
    module = _build_module(state="deleted", check_mode=False, config=_two_loopback_delete_config())
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with does_not_raise():
        instance.manage_state()
    assert len(instance.existing) == 0
    assert len(instance.removed) == 2

    with does_not_raise():
        instance.reconcile_after_failure()

    assert sorted(item.get_identifier_value() for item in instance.existing) == sorted(item.get_identifier_value() for item in instance.before)
    assert _description(instance, "loopback10") == "stale 10"
    assert _description(instance, "loopback11") == "stale 11"
    assert len(instance.removed) == 0
    output = instance.output.format()
    assert output["changed"] is False
    assert sorted(item["interface_name"] for item in output["after"]) == ["loopback10", "loopback11"]

    with does_not_raise():
        instance.reconcile_after_failure()
    assert len(instance.existing) == 2
    assert len(instance.removed) == 0


def test_nd_state_machine_00410() -> None:
    """
    # Summary

    Verify an accepted singular PUT whose later preview failure is swallowed by `ignore_errors` is still applied to `after` and reported
    as sent (issue #597, PR #608 review): the accepted-write marker must be honoured whether the failure propagates or is swallowed.

    ## Test

    - Same spy as `test_standalone_post_write_failure_retains_accepted_update_in_after`, with `ignore_errors` true
    - `manage_state` does not raise
    - `sent` holds loopback10, `existing` carries the updated description, and the result is `changed`

    ## Classes and Methods

    - NDStateMachine._manage_create_update_state()
    - NDStateMachine._apply_accepted()
    """
    spy = _AcceptedThenPreviewFailedSpy(rest_send=_build_rest_send())
    module = _build_module("replaced", False, _bulk_replacement_config()[:1])
    module.params["ignore_errors"] = True
    instance = NDStateMachine(module=module, model_orchestrator=spy)

    with does_not_raise():
        instance.manage_state()

    assert {item.interface_name for item in instance.sent} == {"loopback10"}
    assert instance.existing.get(("192.168.12.151", "loopback10")).config_data.network_os.policy.description == "updated description"
    assert instance.output.format()["changed"] is True


class _FilterModel(NDBaseModel):
    """Small opted-in model used to exercise state-machine routing."""

    identifiers: ClassVar[list[str] | None] = ["name"]
    identifier_strategy: ClassVar[Literal["single"]] = "single"
    supports_gathered_filtering: ClassVar[bool] = True

    name: str
    value: int | None = None

    @classmethod
    def get_argument_spec(cls) -> dict:
        return {
            "config": {
                "type": "list",
                "elements": "dict",
                "options": {
                    "name": {"type": "str"},
                    "value": {"type": "int"},
                },
            }
        }


class _LegacyModel(_FilterModel):
    """Model that deliberately keeps the pre-filtering state-machine path."""

    supports_gathered_filtering: ClassVar[bool] = False


class _FakeOrchestratorBase:
    """Minimal orchestrator accepted through the instance-injection path."""

    supports_bulk_create = False
    supports_bulk_delete = False
    supports_gathered_server_filtering = False
    supports_mutation_outcomes = False

    def __init__(self, model_class, response_data):
        self.model_class = model_class
        self.response_data = response_data
        self.prepare_calls = []
        self.query_calls = []
        self.results = None

    def query_all(self, **kwargs):
        self.query_calls.append(deepcopy(kwargs))
        return deepcopy(self.response_data)

    def prepare_config_data(self, raw_config):
        self.prepare_calls.append(deepcopy(raw_config))
        return raw_config


class _FakeRestSend:
    """REST holder; no request is made by these state-machine tests."""

    def __init__(self, params):
        self.params = params
        self.sender = None
        self.response_handler = None


class _FakeSender:
    ansible_module = None


class _FakeModule:
    def __init__(self, state, config):
        self.params = {
            "state": state,
            "config": config,
            "output_level": "normal",
        }
        self.check_mode = False
        self.no_log_values = set()


def _build_gathered_state_machine(monkeypatch, model_class, state, config, server_filtering=False):
    monkeypatch.setattr(state_machine_module, "NDBaseOrchestrator", _FakeOrchestratorBase)
    monkeypatch.setattr(state_machine_module, "RestSend", _FakeRestSend)
    monkeypatch.setattr(state_machine_module, "Sender", _FakeSender)

    response_data = [
        {"name": "wanted", "value": 10},
        {"name": "other", "value": 20},
    ]
    orchestrator = _FakeOrchestratorBase(model_class, response_data)
    orchestrator.supports_gathered_server_filtering = server_filtering
    machine = NDStateMachine(
        module=_FakeModule(state=state, config=config),
        model_orchestrator=orchestrator,
    )
    return machine, orchestrator


def test_nd_state_machine_00500(monkeypatch) -> None:
    """
    # Summary

    Verify gathered filtering removes non-matching items from `before` and keeps filter criteria out of `proposed`.

    ## Test

    - `state: gathered`, opted-in `_FilterModel`, config filters for `name: wanted`
    - `before` contains only the matching item; `proposed` is empty (filters are not desired state)
    - `gathered` output matches the filtered `before`

    ## Classes and Methods

    - NDStateMachine.__init__()
    - NDConfigCollection.from_api_response()
    """
    machine, orchestrator = _build_gathered_state_machine(
        monkeypatch,
        model_class=_FilterModel,
        state="gathered",
        config=[{"name": "wanted"}],
    )

    assert machine.before.to_ansible_config() == [{"name": "wanted", "value": 10}]
    assert machine.proposed.to_ansible_config() == []
    assert orchestrator.prepare_calls == []
    assert orchestrator.query_calls == [{}]
    assert machine.output.format()["gathered"] == [{"name": "wanted", "value": 10}]


def test_gathered_mixed_valid_and_empty_filter_fails_before_query(monkeypatch) -> None:
    """Reject an explicit empty criterion before the orchestrator can query ND."""
    monkeypatch.setattr(state_machine_module, "NDBaseOrchestrator", _FakeOrchestratorBase)
    monkeypatch.setattr(state_machine_module, "RestSend", _FakeRestSend)
    monkeypatch.setattr(state_machine_module, "Sender", _FakeSender)

    orchestrator = _FakeOrchestratorBase(LocalUserModel, response_data=[])

    with pytest.raises(
        ValueError,
        match=r"contains empty values.*'first_name'",
    ):
        NDStateMachine(
            module=_FakeModule(
                state="gathered",
                config=[
                    {
                        "login_id": "alice",
                        "first_name": "",
                    }
                ],
            ),
            model_orchestrator=orchestrator,
        )

    assert orchestrator.query_calls == []


@pytest.mark.parametrize(
    "policy_filter",
    [
        {"ip": "not-an-ip"},
        {"ip": "10.0.0.1/33"},
        {"ipv6": "not-an-ipv6"},
        {"ipv6": "2001:db8::1/129"},
        {"vrf": ""},
        {"vrf": "v" * 33},
    ],
)
def test_nd_state_machine_00510(
    monkeypatch,
    policy_filter,
) -> None:
    """
    Verify invalid partial loopback filters fail locally before query_all().
    """
    monkeypatch.setattr(
        state_machine_module,
        "NDBaseOrchestrator",
        _FakeOrchestratorBase,
    )
    monkeypatch.setattr(
        state_machine_module,
        "RestSend",
        _FakeRestSend,
    )
    monkeypatch.setattr(
        state_machine_module,
        "Sender",
        _FakeSender,
    )

    orchestrator = _FakeOrchestratorBase(
        LoopbackInterfaceModel,
        response_data=[],
    )
    orchestrator.supports_gathered_server_filtering = True

    config = [
        {
            "config_data": {
                "network_os": {
                    "policy": policy_filter,
                },
            },
        },
    ]

    with pytest.raises(ValueError):
        NDStateMachine(
            module=_FakeModule(
                state="gathered",
                config=config,
            ),
            model_orchestrator=orchestrator,
        )

    assert orchestrator.query_calls == []


def test_nd_state_machine_00520(
    monkeypatch,
) -> None:
    """
    Verify valid CIDR filter input is normalized to bare host form before it is
    sent to the server-query planner and used by the local matcher.
    """
    monkeypatch.setattr(
        state_machine_module,
        "NDBaseOrchestrator",
        _FakeOrchestratorBase,
    )
    monkeypatch.setattr(
        state_machine_module,
        "RestSend",
        _FakeRestSend,
    )
    monkeypatch.setattr(
        state_machine_module,
        "Sender",
        _FakeSender,
    )

    response_data = [
        {
            "switchIp": "192.0.2.10",
            "interfaceName": "loopback10",
            "interfaceType": "loopback",
            "configData": {
                "mode": "managed",
                "networkOS": {
                    "networkOSType": "nx-os",
                    "policy": {
                        "policyType": "loopback",
                        "ip": "10.0.0.1",
                    },
                },
            },
        },
    ]

    orchestrator = _FakeOrchestratorBase(
        LoopbackInterfaceModel,
        response_data=response_data,
    )
    orchestrator.supports_gathered_server_filtering = True

    machine = NDStateMachine(
        module=_FakeModule(
            state="gathered",
            config=[
                {
                    "config_data": {
                        "network_os": {
                            "policy": {
                                "ip": "10.0.0.1/32",
                            },
                        },
                    },
                },
            ],
        ),
        model_orchestrator=orchestrator,
    )

    assert orchestrator.query_calls == [
        {
            "gathered_filters": [
                {
                    "config_data": {
                        "network_os": {
                            "policy": {
                                "ip": "10.0.0.1",
                            },
                        },
                    },
                },
            ],
        },
    ]

    assert machine.output.format()["gathered"][0]["interface_name"] == ("loopback10")


def test_nd_state_machine_00530(monkeypatch) -> None:
    """
    # Summary

    Verify an opted-in model preserves the normal write-state config flow under `merged`.

    ## Test

    - `state: merged`, opted-in `_FilterModel`, config has `name: wanted, value: 10`
    - `before` contains the full inventory (no filtering for write states)
    - `proposed` contains the caller-prepared user config
    - `prepare_config_data` is not called by the state machine

    ## Classes and Methods

    - NDStateMachine.__init__()
    """
    machine, orchestrator = _build_gathered_state_machine(
        monkeypatch,
        model_class=_FilterModel,
        state="merged",
        config=[{"name": "wanted", "value": 10}],
    )

    assert machine.before.to_ansible_config() == [
        {"name": "wanted", "value": 10},
        {"name": "other", "value": 20},
    ]
    assert machine.proposed.to_ansible_config() == [{"name": "wanted", "value": 10}]
    assert orchestrator.prepare_calls == []
    assert orchestrator.query_calls == [{}]


def test_nd_state_machine_00540(monkeypatch) -> None:
    """
    # Summary

    Verify a model without gathered filtering opt-in preserves the legacy gathered flow.

    ## Test

    - `state: gathered`, `_LegacyModel` (opt-in disabled), config has `name: wanted`
    - `before` contains the full inventory (no filtering applied)
    - `proposed` contains the user config as-is (legacy behavior)

    ## Classes and Methods

    - NDStateMachine.__init__()
    """
    machine, orchestrator = _build_gathered_state_machine(
        monkeypatch,
        model_class=_LegacyModel,
        state="gathered",
        config=[{"name": "wanted"}],
    )

    assert machine.before.to_ansible_config() == [
        {"name": "wanted", "value": 10},
        {"name": "other", "value": 20},
    ]
    assert machine.proposed.to_ansible_config() == [{"name": "wanted"}]
    assert orchestrator.prepare_calls == []
    assert orchestrator.query_calls == [{}]


def test_nd_state_machine_00550(monkeypatch) -> None:
    """
    # Summary

    Verify gathered filters are forwarded to `query_all` when both model and orchestrator opt in.

    ## Test

    - `state: gathered`, opted-in `_FilterModel`, server filtering enabled
    - `query_all` receives `gathered_filters` with the user config
    - Local filtering still applies; `before` contains only the match; `proposed` is empty

    ## Classes and Methods

    - NDStateMachine.__init__()
    """
    config = [{"name": "wanted"}]
    machine, orchestrator = _build_gathered_state_machine(
        monkeypatch,
        model_class=_FilterModel,
        state="gathered",
        config=config,
        server_filtering=True,
    )

    assert orchestrator.query_calls == [{"gathered_filters": config}]
    # Server-side filtering remains candidate reduction; local matching is
    # still authoritative and keeps criteria out of proposed configuration.
    assert machine.before.to_ansible_config() == [{"name": "wanted", "value": 10}]
    assert machine.proposed.to_ansible_config() == []


def test_nd_state_machine_00560(monkeypatch) -> None:
    """
    # Summary

    Verify an empty gathered config is forwarded explicitly as an empty list.

    ## Test

    - `state: gathered`, opted-in `_FilterModel`, empty config, server filtering enabled
    - `query_all` receives `gathered_filters: []` (not omitted)
    - `before` contains the full inventory (no filter criteria to apply)

    ## Classes and Methods

    - NDStateMachine.__init__()
    """
    machine, orchestrator = _build_gathered_state_machine(
        monkeypatch,
        model_class=_FilterModel,
        state="gathered",
        config=[],
        server_filtering=True,
    )

    assert orchestrator.query_calls == [{"gathered_filters": []}]
    assert machine.before.to_ansible_config() == [
        {"name": "wanted", "value": 10},
        {"name": "other", "value": 20},
    ]


@pytest.mark.parametrize("state", ["merged", "replaced", "overridden", "deleted"])
def test_nd_state_machine_00570(monkeypatch, state) -> None:
    """
    # Summary

    Verify write states never receive `gathered_filters` even when server filtering is enabled.

    ## Test

    - Parametrized over `merged`, `replaced`, `overridden`, `deleted`
    - Server filtering enabled, but `query_all` receives no `gathered_filters`

    ## Classes and Methods

    - NDStateMachine.__init__()
    """
    machine, orchestrator = _build_gathered_state_machine(
        monkeypatch,
        model_class=_FilterModel,
        state=state,
        config=[{"name": "wanted", "value": 10}],
        server_filtering=True,
    )

    assert machine.state == state
    assert orchestrator.query_calls == [{}]


def test_nd_state_machine_00580(monkeypatch) -> None:
    """
    # Summary

    Verify a legacy model does not forward gathered filters even when the orchestrator opts in.

    ## Test

    - `state: gathered`, `_LegacyModel` (opt-in disabled), server filtering enabled
    - `query_all` receives no `gathered_filters` (model gate prevents forwarding)

    ## Classes and Methods

    - NDStateMachine.__init__()
    """
    machine, orchestrator = _build_gathered_state_machine(
        monkeypatch,
        model_class=_LegacyModel,
        state="gathered",
        config=[{"name": "wanted"}],
        server_filtering=True,
    )

    assert machine.state == "gathered"
    assert orchestrator.query_calls == [{}]


@pytest.mark.parametrize(
    "model_class, filter_item",
    [
        (
            EthernetAccessInterfaceModel,
            {"config_data": {"network_os": {"policy": {"access_vlan": 0}}}},
        ),
        (
            EthernetTrunkHostInterfaceModel,
            {"config_data": {"network_os": {"policy": {"native_vlan": 4095}}}},
        ),
        (
            EthernetTrunkHostInterfaceModel,
            {"config_data": {"network_os": {"policy": {"allowed_vlans": "4095"}}}},
        ),
        (
            FabricUpdateGroupModel,
            {"execution": "invalid"},
        ),
        (
            AccessVpcHostInterfaceModel,
            {"config_data": {"network_os": {"policy": {"access_vlan": 4095}}}},
        ),
        (
            TrunkVpcHostInterfaceModel,
            {"config_data": {"network_os": {"policy": {"allowed_vlans": "4095"}}}},
        ),
        (CommunityListModel, {"type": "invalid"}),
        (ExtendedCommunityListModel, {"name": "invalid/name"}),
        (PrefixListModel, {"ip_version": "invalid"}),
        (AclModel, {"name": "invalid/name"}),
        (RouteMapModel, {"name": "invalid/name"}),
    ],
    ids=[
        "access-vlan-out-of-range",
        "native-vlan-out-of-range",
        "allowed-vlans-out-of-range",
        "fabric-update-execution-invalid",
        "vpc-access-vlan-out-of-range",
        "vpc-trunk-allowed-vlans-out-of-range",
        "community-list-type-invalid",
        "extended-community-list-name-invalid",
        "prefix-list-ip-version-invalid",
        "acl-name-invalid",
        "route-map-name-invalid",
    ],
)
def test_nd_state_machine_00590(monkeypatch, model_class, filter_item) -> None:
    """Verify invalid child-branch filters fail before the resource query."""
    monkeypatch.setattr(state_machine_module, "NDBaseOrchestrator", _FakeOrchestratorBase)
    monkeypatch.setattr(state_machine_module, "RestSend", _FakeRestSend)
    monkeypatch.setattr(state_machine_module, "Sender", _FakeSender)

    orchestrator = _FakeOrchestratorBase(model_class, response_data=[])
    orchestrator.supports_gathered_server_filtering = True

    with pytest.raises(ValueError):
        NDStateMachine(
            module=_FakeModule(
                state="gathered",
                config=[filter_item],
            ),
            model_orchestrator=orchestrator,
        )

    assert orchestrator.query_calls == []
