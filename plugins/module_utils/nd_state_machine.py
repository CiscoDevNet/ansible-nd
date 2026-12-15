# Copyright: (c) 2026, Gaspard Micol (@gmicol) <gmicol@cisco.com>
# Copyright: (c) 2026, Shreyas Srish (@shrsr) <ssrish@cisco.com>

# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, annotations, division, print_function

import logging
from collections.abc import Sequence
from contextlib import nullcontext
from copy import deepcopy
from dataclasses import replace
from typing import Any, Callable

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.cisco.nd.plugins.module_utils.common.exceptions import (
    NDStateMachineError,
)
from ansible_collections.cisco.nd.plugins.module_utils.gathered_filter import (
    filter_gathered_response,
    validate_gathered_filters,
)
from ansible_collections.cisco.nd.plugins.module_utils.models.base import NDBaseModel
from ansible_collections.cisco.nd.plugins.module_utils.nd_config_collection import (
    NDConfigCollection,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd_output import NDOutput
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_plan import (
    NDStatePlan,
    NDStatePlanner,
)
from ansible_collections.cisco.nd.plugins.module_utils.nd_state_reconciliation import (
    MutationCheckpoint,
    MutationEffect,
    MutationJournal,
    MutationOperation,
    MutationOutcome,
    MutationResourceOutcome,
    MutationResult,
    MutationResultError,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base import (
    NDBaseOrchestrator,
)
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.base_interface import NDBaseInterfaceOrchestrator
from ansible_collections.cisco.nd.plugins.module_utils.orchestrators.types import MutationResponseType
from ansible_collections.cisco.nd.plugins.module_utils.rest.response_handler_nd import (
    ResponseHandler,
)
from ansible_collections.cisco.nd.plugins.module_utils.rest.rest_send import MutationAttempt, RestSend
from ansible_collections.cisco.nd.plugins.module_utils.rest.results import Results
from ansible_collections.cisco.nd.plugins.module_utils.rest.sender_nd import Sender

log = logging.getLogger(__name__)


class NDStateMachine:
    """
    Generic State Machine for Nexus Dashboard (Bulk Support).
    """

    mutation_outcomes_deferred = False

    def __init__(
        self,
        module: AnsibleModule,
        model_orchestrator: type[NDBaseOrchestrator] | NDBaseOrchestrator,
        config: list | None = None,
        *,
        defer_interface_mutation_outcomes: bool = False,
    ):
        """
        Initialize the ND State Machine.

        ``config``: optional caller-prepared config list used to build the
        proposed collection. When omitted, ``module.params["config"]`` is used.
        Callers that need ``prepare_config_data`` transforms (switch-id backfill,
        payload nesting) must run it themselves and pass the result here (or write
        it back to ``module.params["config"]``); the state machine no longer calls
        ``prepare_config_data`` so non-idempotent orchestrators are not run twice.

        ``defer_interface_mutation_outcomes`` opts an interface module into tracking
        its queued writes. The caller must finalize after removing and deploying.
        """
        self.module = module

        # REST infrastructure
        sender = Sender()
        sender.ansible_module = self.module
        rest_send_params = dict(self.module.params)
        rest_send_params["check_mode"] = self.module.check_mode
        self.rest_send = RestSend(rest_send_params)
        self.rest_send.sender = sender
        self.rest_send.response_handler = ResponseHandler()

        # Operation tracking
        self.output = NDOutput(
            output_level=module.params.get("output_level", "normal"),
            state=module.params.get("state", ""),
        )
        self.results = Results()
        self.results.state = self.module.params.get("state", "")
        self.results.check_mode = self.module.check_mode

        # Configuration
        # Accept either an orchestrator instance or a class.
        if isinstance(model_orchestrator, type) and issubclass(model_orchestrator, NDBaseOrchestrator):
            self.model_orchestrator = model_orchestrator(rest_send=self.rest_send, results=self.results)
        elif isinstance(model_orchestrator, NDBaseOrchestrator):
            self.model_orchestrator = model_orchestrator
            self.model_orchestrator.results = self.results
        else:
            raise NDStateMachineError(f"model_orchestrator must be an NDBaseOrchestrator class or instance. Got: {type(model_orchestrator)}")

        self.model_class = self.model_orchestrator.model_class
        self.state = self.module.params["state"]
        self.mutation_outcomes_deferred = defer_interface_mutation_outcomes
        if self.mutation_outcomes_deferred and not isinstance(self.model_orchestrator, NDBaseInterfaceOrchestrator):
            raise NDStateMachineError("Deferred mutation outcomes require an interface orchestrator")

        # Cached flags
        self.check_mode = self.module.check_mode
        self.ignore_errors = self.module.params.get("ignore_errors", False)
        self.supports_bulk_create = self.model_orchestrator.supports_bulk_create
        self.supports_bulk_delete = self.model_orchestrator.supports_bulk_delete

        # Mask secret input values in the invocation echo. Ansible auto-masks
        # ``no_log`` argument-spec params, but secrets in free-form/nested dicts
        # have no static suboption to flag; the model declares them via
        # ``collect_secret_values`` and we register them here, generically for
        # every module rather than per-module boilerplate. ``no_log_values`` is
        # always present on a real AnsibleModule; guard for module stubs.
        if hasattr(self.module, "no_log_values"):
            for config_item in self.module.params.get("config") or []:
                self.module.no_log_values |= self.model_class.collect_secret_values(config_item)

        # Validate user input and build proposed — fail fast on bad config
        # before spending time on network queries. Filter validation errors
        # are user-input errors, not initialization failures.
        raw_config = config if config is not None else (self.module.params.get("config") or [])
        self.gathered_filtering_enabled = self.state == "gathered" and self.model_class.supports_gathered_filtering

        if self.gathered_filtering_enabled and raw_config:
            raw_config = validate_gathered_filters(
                filters=raw_config,
                normalize_filter=self.model_class.normalize_gathered_filter,
                supported_properties=self.model_class.gathered_filter_properties,
                supported_aliases=self.model_class.gathered_filter_aliases,
            )

        # ``prepare_config_data`` (switch-id backfill, payload transforms) is
        # the caller's responsibility. Workflow coordinators already run it and
        # write the result back to ``module.params["config"]``; ``nd_manage_links``
        # passes its prepared copy via ``config=``. Running it here as well would
        # double-transform non-idempotent orchestrators (e.g. nd_vrf/nd_network),
        # reverting user-supplied fields to their hardcoded defaults.
        proposed_config = [] if self.gathered_filtering_enabled else raw_config

        try:
            self.proposed = NDConfigCollection.from_ansible_config(
                data=proposed_config,
                model_class=self.model_class,
                context={"state": self.state},
            )

            # Query ND and build state collections.
            response_data = self._query_existing(raw_config)
            # State of configuration objects in ND before change execution
            if self.gathered_filtering_enabled:
                # Models already built and filtered — use directly.
                self.before = NDConfigCollection(model_class=self.model_class, items=response_data)
            else:
                self.before = NDConfigCollection.from_api_response(response_data=response_data, model_class=self.model_class)
            # Opaque authentication settings are discovered only in the
            # controller response, so the argument specification cannot mark
            # their values no_log. Register each model-declared value now so
            # Ansible scrubs it from verbose API responses and replacement
            # payloads as well as the ordinary module result. Gathered responses
            # already contain validated model instances; write-state responses
            # are converted above before applying the same masking pass.
            if hasattr(self.module, "no_log_values"):
                for existing_item in self.before:
                    self.module.no_log_values |= existing_item.collect_replacement_secret_values()
            # Surface controller objects whose type this module does not model. They
            # are preserved as opaque read-only records (see the links tolerant read
            # path) and are protected from implicit/explicit modification below.
            self._warn_unsupported(self.before)
            # State of current configuration objects in ND during change execution
            self.existing = self.before.copy()
            # Ongoing collection of configuration objects that were changed
            self.sent = NDConfigCollection(model_class=self.model_class)
            # Configuration objects removed from ND this run. Kept separate from
            # ``sent`` (created/updated) because a delete stages pending config that
            # some modules must still save/deploy, while others must not treat a
            # deleted object as a save/deploy target.
            self.removed = NDConfigCollection(model_class=self.model_class)

            # Argument-spec ``config.options`` drives pruning of gathered output
            # so it round-trips cleanly as ``config``. Derived from the model,
            # so it is generic across modules and needs no per-module wiring.
            gathered_spec = self.model_class.get_argument_spec().get("config", {}).get("options", {}) or {}

            self.output.assign(
                after=self.existing,
                before=self.before,
                proposed=self.proposed,
                gathered_spec=gathered_spec,
            )

            if self.model_orchestrator.supports_mutation_outcomes:
                self.confirmed = self.before.copy()
                self.journal = MutationJournal()
                self._update_output_from_journal()
            elif self._tracks_mutation_outcomes:
                self.confirmed = self.existing
                self.journal = MutationJournal()
                if self.mutation_outcomes_deferred and isinstance(self.model_orchestrator, NDBaseInterfaceOrchestrator):
                    self.model_orchestrator.record_interface_mutation = self._record_interface_mutation

        except Exception as e:
            raise NDStateMachineError(f"Initialization failed: {str(e)}") from e

    def _query_existing(self, raw_config: list) -> list[dict[str, Any]] | list[NDBaseModel]:
        """
        Query existing resources from ND.

        When gathered filtering is active, returns pre-built model instances
        (already validated and deduplicated). When inactive, returns raw API
        response dicts for NDConfigCollection.from_api_response().
        """
        server_filtering_enabled = self.gathered_filtering_enabled and self.model_orchestrator.supports_gathered_server_filtering

        query_kwargs = {}
        if server_filtering_enabled:
            query_kwargs["gathered_filters"] = raw_config

        response_data = self.model_orchestrator.query_all(**query_kwargs)

        if self.gathered_filtering_enabled:
            response_data = filter_gathered_response(
                response_data=response_data,
                filters=raw_config,
                model_class=self.model_class,
                normalize_filter=None,
            )

        return response_data

    # State Management (core function)
    def manage_state(self) -> None:
        """
        Manage state according to desired configuration.
        """
        if self.state == "gathered":
            # Read-only state: __init__ already queried the existing objects and
            # assigned them as ``after`` in the output, so no plan or mutation is needed.
            return

        if self.model_orchestrator.supports_mutation_outcomes:
            self._manage_outcome_state()
            return

        if not self._tracks_mutation_outcomes or self.mutation_outcomes_deferred:
            self._manage_standard_state()
            return

        try:
            self._manage_standard_state()
        except Exception as error:
            if self.journal.checkpoints:
                self._finalize_outcome_failure(error)
            raise
        if self.journal.checkpoints:
            self._update_output_from_journal()

    def _manage_standard_state(self) -> None:
        plan = self._build_plan()
        if self.state in ["merged", "replaced", "overridden"]:
            proposed_items = list(self.proposed)

            # Policy-required-on-create guard (issue #350) runs FIRST: it is local-only (self.existing is
            # already in memory), so it fails before the API-backed capability preflight below and before
            # _manage_create_update_state mutates self.existing, which NDOutput aliases as `after`. The shared
            # planner supplies the exact create subset used by standalone and aggregate workflows.
            items_to_create = list(plan.creates)

            # Normalize preflight failures to NDStateMachineError (PR #362 review, gmicol). Preflight
            # hooks can raise validation errors directly,
            # but nd_interface_svi and nd_interface_subinterface_managed/_unmanaged catch only
            # NDStateMachineError at their entrypoint. Without this wrap a policy-less (or capability) preflight
            # failure in those modules escapes as an unhandled RuntimeError, bypassing fail_json and losing the
            # structured before/after/changed output the guard exists to provide. This wrap deliberately does
            # NOT route through _execute_operation: preflights must run in check mode too, and
            # _execute_operation skips execution during a dry-run.
            try:
                self.model_orchestrator.preflight_create(items_to_create)

                # Capability preflight runs here -- before _manage_create_update_state, whose mutations are
                # skipped in check mode -- so dry-runs surface incapable switches (PR #275 / issue #273).
                self.model_orchestrator.preflight(proposed_items)
                self.model_orchestrator.preflight_upserts((*plan.creates, *plan.updates))
            except NDStateMachineError:
                raise
            except Exception as e:
                raise NDStateMachineError(f"Preflight failed: {e}") from e

            # Some resources require an ordered prerequisite mutation after
            # every validation has passed but before their final updates.
            # The default hook is a no-op. Interface Groups use it to remove
            # a member from its current group before adding it to another.
            # Keep this outside the preflight exception wrapper because an
            # implementation can issue a real controller mutation here.
            try:
                self.model_orchestrator.prepare_mutations(
                    existing=self.existing,
                    proposed=self.proposed,
                    check_mode=self.check_mode,
                )
            except NDStateMachineError:
                raise
            except Exception as e:
                raise NDStateMachineError(f"Failed to prepare mutations: {e}") from e

            self._manage_create_update_state(plan)

            if self.state == "overridden":
                self._manage_override_deletions(plan)

        elif self.state == "deleted":
            # Capability preflight intentionally NOT run for deletes: removing configuration does not
            # depend on a switch's capability to host the interface type (PR #275 scope decision).
            # The delete-specific guards run via preflight_delete inside _manage_delete_state.
            self._manage_delete_state(plan)

        else:
            raise NDStateMachineError(f"Invalid state: {self.state}")

    def _manage_outcome_state(self) -> None:
        """Plan without mutating confirmed state; preflight every write first."""
        try:
            plan = self._build_plan()
            # The common planner is shallowly frozen. Own execution evidence
            # before callbacks can enrich or mutate any of its resource models.
            # Collection copies occur once per boundary, never per resource.
            self.plan = replace(
                plan,
                before=plan.before.copy(),
                proposed=plan.proposed.copy(),
                after=plan.after.copy(),
                creates=deepcopy(plan.creates),
                updates=deepcopy(plan.updates),
                deletes=deepcopy(plan.deletes),
            )
            self.planned = self.plan.after.copy()
            if self.state in ("merged", "replaced", "overridden"):
                self.model_orchestrator.preflight_create(list(deepcopy(self.plan.creates)))
                self.model_orchestrator.preflight(list(deepcopy(self.plan.proposed)))
                self.model_orchestrator.preflight_upserts((*self.plan.creates, *self.plan.updates))
            self.model_orchestrator.preflight_delete(list(deepcopy(self.plan.deletes)))
        except Exception as error:
            self._finalize_outcome_failure(error)
            self.output.assign(failed=True)
            raise NDStateMachineError(f"Planning/preflight failed: {error}") from error

        if self.check_mode:
            self._update_output_from_journal()
            self.output.set_changed(self.plan.changed)
            self.output.set_after_state(self.planned, status="planned")
            self._assign_snapshot_diff(self.planned)
            return

        try:
            # TODO: Merge this opt-in bridge into PR #525's unified executor.
            for item in self.plan.updates:
                self._execute_outcome_request(MutationOperation.UPDATE, (item,), self.model_orchestrator.update, item)
            if self.plan.creates:
                if self.supports_bulk_create:
                    self._execute_outcome_request(MutationOperation.CREATE, self.plan.creates, self.model_orchestrator.create_bulk, list(self.plan.creates))
                else:
                    for item in self.plan.creates:
                        self._execute_outcome_request(MutationOperation.CREATE, (item,), self.model_orchestrator.create, item)
            if self.plan.deletes:
                if self.supports_bulk_delete:
                    self._execute_outcome_request(MutationOperation.DELETE, self.plan.deletes, self.model_orchestrator.delete_bulk, list(self.plan.deletes))
                else:
                    for item in self.plan.deletes:
                        self._execute_outcome_request(MutationOperation.DELETE, (item,), self.model_orchestrator.delete, item)
        except Exception as error:
            self._finalize_outcome_failure(error)
            raise
        # Effects advance per request; public output is materialized only at exit.
        self._update_output_from_journal()

    def _finalize_outcome_failure(self, error: BaseException) -> None:
        """Publish partial evidence without hiding an earlier execution failure."""
        try:
            self._update_output_from_journal()
        except Exception as output_error:
            # The complete projection is unavailable. Preserve proven change,
            # but do not let initialized output advertise a safe final snapshot.
            self.output.set_changed(self.journal.changed)
            self.output.mark_after_unknown()
            self.output.assign(
                failed=True,
                reconciliation_complete=False,
                may_have_changed=self.journal.may_have_changed,
                unknown_identifiers=list(self.journal.unknown_identifiers),
                mutation_errors=[str(error), f"Failed to finalize mutation output: {output_error}"],
            )
            raise NDStateMachineError(f"{error}; Failed to finalize mutation output: {output_error}") from error

    def _execute_outcome_request(self, operation: MutationOperation, items, method, *args) -> None:
        """Reconcile resource evidence before propagating task failure."""
        checkpoint = self._open_mutation_checkpoint(operation, items)
        request_transport = self.model_orchestrator.rest_send
        previous_max_attempts = request_transport.max_attempts
        request_transport.max_attempts = 1
        try:
            response = method(*deepcopy(args))
            if not isinstance(response, MutationResult):
                raise TypeError("Outcome-aware mutation must return MutationResult")
            checkpoint.resolve_resources(response)
        except Exception as error:
            if checkpoint.outcome is MutationOutcome.NOT_ATTEMPTED:
                checkpoint.resolve(MutationOutcome.UNKNOWN, may_have_changed=True, error=str(error))
        finally:
            request_transport.max_attempts = previous_max_attempts

        self.existing = self.confirmed
        self._record_mutation_effects(operation, self._confirmed_models(checkpoint))
        if checkpoint.outcome is not MutationOutcome.SUCCEEDED:
            raise NDStateMachineError(f"{operation.value} failed: {checkpoint.error or checkpoint.outcome.value}")

    def _open_mutation_checkpoint(self, operation: MutationOperation, items: Sequence[NDBaseModel]) -> MutationCheckpoint:
        effects = tuple(
            MutationEffect(
                operation,
                item.get_identifier_value(),
                self.confirmed.get(item.get_identifier_value()),
                None if operation is MutationOperation.DELETE else item,
            )
            for item in items
        )
        return self.journal.open(phase=operation.value, effects=effects)

    @staticmethod
    def _confirmed_models(checkpoint: MutationCheckpoint) -> list[NDBaseModel]:
        """Return the models whose complete effects are known."""
        accepted = []
        for effect in checkpoint.confirmed_effects:
            model = effect.before if effect.operation is MutationOperation.DELETE else effect.after
            if model is not None:
                accepted.append(model)
        return accepted

    def _record_mutation_effects(self, operation: MutationOperation, accepted: Sequence[NDBaseModel]) -> None:
        if not accepted:
            return
        if operation is MutationOperation.DELETE:
            self._apply_removed(accepted)
        else:
            self._apply_accepted(accepted)

    def _assign_snapshot_diff(self, after) -> None:
        diff = {"before": self.before.to_ansible_config(), "after": after.to_ansible_config()} if self.before.get_diff_collection(after) else []
        self.output.assign(diff=diff)

    @property
    def _tracks_mutation_outcomes(self) -> bool:
        return self.mutation_outcomes_deferred or getattr(self.model_orchestrator, "track_mutation_outcomes", False)

    def finalize_mutation_outcomes(self, error: BaseException | None = None) -> None:
        """Publish deferred evidence after the module finishes its physical writes."""
        if not self.mutation_outcomes_deferred or not self.journal.checkpoints:
            return
        if error is None:
            self._update_output_from_journal()
        else:
            self._finalize_outcome_failure(error)

    def _record_interface_mutation(
        self,
        operation: MutationOperation,
        identifiers: Sequence[tuple[str, str]],
        result: MutationResult | None,
        attempts: Sequence[MutationAttempt],
        error: Exception | None = None,
    ) -> None:
        """Record an interface request at execution time, after its queue is reconciled."""
        effects = tuple(
            MutationEffect(operation, identifier, self.confirmed.get(identifier) if operation is MutationOperation.DELETE else None, None)
            for identifier in identifiers
        )
        checkpoint = self.journal.open(phase=operation.value, effects=effects)
        checkpoint.attempts = tuple(attempts)
        if result is None:
            self._resolve_untyped_mutation(checkpoint, (), error)
        else:
            checkpoint.resolve_resources(result)
        if operation is MutationOperation.DELETE:
            self._record_mutation_effects(operation, self._confirmed_models(checkpoint))
        elif operation is MutationOperation.DEPLOY:
            sent = [attempt for attempt in attempts if attempt.handed_off is not False]
            if sent and sent[-1].modified is False:
                # The final no-op settles only that attempt. An earlier send can
                # still provide evidence of change or leave its effect unresolved.
                checkpoint.changed = checkpoint.confirmed_attempt_change
                checkpoint.may_have_changed = checkpoint.may_have_changed or any(attempt.modified is None for attempt in sent[:-1])

    def _update_output_from_journal(self) -> None:
        """Publish proven change and preserve per-resource failure evidence."""
        standard_result = not self.model_orchestrator.supports_mutation_outcomes
        action_results = []
        for checkpoint in self.journal.checkpoints:
            outcomes = {item.identifier: item for item in checkpoint.resource_outcomes}
            confirmed_identifiers = {effect.identifier for effect in checkpoint.confirmed_effects}
            for effect in checkpoint.effects:
                outcome = outcomes.get(effect.identifier)
                status = outcome.outcome if outcome else checkpoint.outcome
                after_known = outcome is None or outcome.after_known
                record = {
                    "identifier": effect.identifier,
                    "operation": effect.operation.value,
                    "outcome": status.value,
                    "effect_confirmed": effect.identifier in confirmed_identifiers or (outcome is not None and not after_known and outcome.changed),
                    "statuses": list(outcome.statuses) if outcome else [],
                    "messages": list(outcome.messages) if outcome else [checkpoint.error] if checkpoint.error else [],
                    "correlation": list(outcome.evidence) if outcome else [],
                }
                if not after_known:
                    record["after_known"] = False
                action_results.append(record)
        self.output.set_changed(self.journal.changed)
        if not standard_result:
            self.output.assign(failed=self.journal.has_failed)
        configuration_checkpoints = [checkpoint for checkpoint in self.journal.checkpoints if checkpoint.phase != MutationOperation.DEPLOY.value]
        after_unknown = any(checkpoint.outcome is MutationOutcome.UNKNOWN for checkpoint in configuration_checkpoints)
        unknown_identifiers = dict.fromkeys(identifier for checkpoint in configuration_checkpoints for identifier in checkpoint.unknown_identifiers)
        self.output.assign(
            action_results=action_results,
            may_have_changed=self.journal.may_have_changed,
            reconciliation_complete=not after_unknown,
            unknown_identifiers=list(unknown_identifiers),
            mutation_errors=[checkpoint.error for checkpoint in self.journal.checkpoints if checkpoint.error],
        )
        plan = getattr(self, "plan", None)
        if plan is not None:
            attempted = {(item["operation"], item["identifier"]): item["outcome"] for item in action_results}
            self.output.assign(
                planned_operations=[
                    {
                        "identifier": item.get_identifier_value(),
                        "operation": operation.value,
                        "outcome": attempted.get((operation.value, item.get_identifier_value()), MutationOutcome.NOT_ATTEMPTED.value),
                    }
                    for operation, items in (
                        (MutationOperation.UPDATE, plan.updates),
                        (MutationOperation.CREATE, plan.creates),
                        (MutationOperation.DELETE, plan.deletes),
                    )
                    for item in items
                ]
            )
        if after_unknown:
            self.output.mark_after_unknown()
        elif standard_result:
            # Keep the standard executor's diff format and let the module report task failure.
            self.output.assign(after=self.confirmed, after_status="confirmed")
        else:
            self.output.set_after_state(self.confirmed)
            self._assign_snapshot_diff(self.confirmed)

    def _execute_operation(
        self,
        operation: Callable[..., MutationResponseType],
        *args: Any,
        mutation: tuple[MutationOperation, Sequence[NDBaseModel]],
        error_msg_prefix: str = "Operation failed",
        recover_accepted: Callable[[], Sequence[NDBaseModel]] | None = None,
        record_accepted: Callable[[Sequence[NDBaseModel]], None] | None = None,
        **kwargs: Any,
    ) -> list[NDBaseModel]:
        """Choose and record the accepted subset before returning or reporting a failure."""
        phase, items = mutation
        failure = None
        if self.check_mode:
            accepted = list(items)
        elif phase is MutationOperation.DELETE and self.mutation_outcomes_deferred:
            # Queuing a deletion is not evidence of a controller write.
            accepted = []
            try:
                operation(*args, **kwargs)
            except Exception as error:
                failure = error
        else:
            accepted, failure = self._resolve_operation(lambda: operation(*args, **kwargs), phase, items, recover_accepted)
        if record_accepted is None:
            self._record_mutation_effects(phase, accepted)
        else:
            record_accepted(accepted)
        if failure is not None and not self.ignore_errors:
            raise NDStateMachineError(f"{error_msg_prefix}: {failure}") from failure
        return accepted

    def _resolve_operation(
        self,
        operation: Callable[[], MutationResponseType],
        phase: MutationOperation,
        items: Sequence[NDBaseModel],
        recover_accepted: Callable[[], Sequence[NDBaseModel]] | None,
    ) -> tuple[list[NDBaseModel], Exception | None]:
        checkpoint = None
        if self._tracks_mutation_outcomes:
            checkpoint = self._open_mutation_checkpoint(phase, items)
            transport = self.model_orchestrator.rest_send

        response = None
        failure = None
        try:
            with transport.capture_mutation_attempts() if checkpoint is not None else nullcontext(()) as attempts:
                try:
                    response = operation()
                finally:
                    if checkpoint is not None:
                        checkpoint.attempts = tuple(attempts)
        except Exception as error:
            failure = error
            if isinstance(error, MutationResultError):
                response = error.result

        recovered = []
        if failure is not None and recover_accepted is not None and not (self.mutation_outcomes_deferred and isinstance(response, MutationResult)):
            try:
                recovered = list(recover_accepted())
            except Exception:  # pylint: disable=broad-exception-caught
                log.exception("Could not recover accepted effects for %s", phase.value)

        accepted = list(items) if failure is None else recovered
        if checkpoint is not None:
            if recovered and not isinstance(response, MutationResult):
                response = MutationResult(tuple(MutationResourceOutcome(key, MutationOutcome.UNKNOWN) for key in checkpoint.affected_identifiers))
            if isinstance(response, MutationResult):
                checkpoint.resolve_resources(response, recovered)
                accepted = self._confirmed_models(checkpoint)
                if failure is None and checkpoint.error:
                    failure = RuntimeError(checkpoint.error)
            else:
                accepted = self._resolve_untyped_mutation(checkpoint, items, failure)

        return accepted, failure

    def _resolve_untyped_mutation(
        self,
        checkpoint: MutationCheckpoint,
        items: Sequence[NDBaseModel],
        failure: Exception | None,
    ) -> list[NDBaseModel]:
        """Resolve a tracked write whose endpoint uses ordinary REST results."""
        attempts = [attempt for attempt in checkpoint.attempts if attempt.handed_off is not False]
        if failure is not None:
            rejected = (
                len(attempts) == 1
                and attempts[0].return_code in self.model_orchestrator.mutation_rejection_statuses
                and not checkpoint.confirmed_attempt_change
            )
            unknown = bool(attempts) and not rejected
            checkpoint.resolve(
                MutationOutcome.UNKNOWN if unknown else MutationOutcome.FAILED,
                may_have_changed=unknown,
                error="Write outcome could not be confirmed" if unknown else "Write failed",
            )
            return []

        if all(attempt.modified is False for attempt in attempts):
            checkpoint.resolve(MutationOutcome.SUCCEEDED)
            return []
        if attempts[-1].modified is False:
            # A no-op receipt leaves effects from preceding attempts unresolved.
            checkpoint.resolve(MutationOutcome.UNKNOWN, may_have_changed=True, error="Earlier write outcome could not be confirmed")
            return []
        checkpoint.resolve(MutationOutcome.SUCCEEDED, changed=True)
        return list(items)

    def _build_plan(self, state: str | None = None) -> NDStatePlan:
        """Calculate all operations without invoking an orchestrator mutation method."""
        try:
            before = getattr(self, "before", None)
            if before is None:
                before = self.existing
            return NDStatePlanner.plan(
                state=state or self.state,
                before=before,
                proposed=self.proposed,
                ignore_errors=getattr(self, "ignore_errors", False),
            )
        except Exception as e:
            raise NDStateMachineError(str(e)) from e

    def _manage_create_update_state(self, plan: NDStatePlan | None = None) -> None:
        """
        # Summary

        Execute the create/update portion of a precomputed state plan (merged/replaced/overridden). Classification reads `existing` but
        never mutates it; each item is applied to `existing` (which `NDOutput` reports as `after`) only after its request is accepted,
        or in check mode, so a failed run reports `after` and `changed` that describe controller state (issue #597). Qualified updates
        are sent in ND 4.3.1 bulk modify batches; a partial 207 applies only the accepted subset.

        ## Raises

        ### NDStateMachineError

        - If classifying a proposed item fails and `ignore_errors` is false.
        - If an update or create request fails and `ignore_errors` is false.
        """
        plan = plan or self._build_plan()
        execution_baseline = self.existing.copy()
        items_to_create: list[NDBaseModel] = []
        items_to_update: list[NDBaseModel] = []
        items_with_no_diff: list[NDBaseModel] = []

        for proposed_item in self.proposed:
            identifier = None
            try:
                # Extract identifier
                identifier = proposed_item.get_identifier_value()
                # Never modify an existing object this module preserves read-only
                # (unsupported policy type); fail with a focused message instead of
                # silently converting it via replace/override.
                existing_match = self.existing.get(identifier)
                if existing_match is not None and getattr(existing_match, "is_unsupported_policy", False):
                    raise NDStateMachineError(existing_match.describe_unsupported_policy() + "; this module cannot modify it.")

                # Full replacement PUTs must retain only those existing values
                # the model explicitly declares as dynamic or intentionally
                # unsupported-but-writable. Prepare the same candidate for the
                # diff and eventual update so an omitted controller-assigned
                # value cannot cause a perpetual diff or an accidental reset.
                # Merged state already starts from the existing object.
                final_candidate = proposed_item
                if self.state != "merged" and existing_match is not None:
                    final_candidate = proposed_item.prepare_for_replacement(existing_match)

                # Determine diff status
                # For merged state, only compare fields explicitly provided by
                # the user so that Pydantic default values do not trigger false
                # diffs or overwrite existing configuration.
                exclude_unset = self.state == "merged"
                diff_status = self.existing.get_diff_config(final_candidate, exclude_unset=exclude_unset)

                # No changes needed
                if diff_status == "no_diff":
                    # Prefer the complete controller model over a sparse merged
                    # proposal.  Interface deploy reconciliation needs the full
                    # parent/member context to validate any derived 207 rows.
                    items_with_no_diff.append(existing_match or final_candidate)
                    continue

                # Build the item to send WITHOUT touching self.existing (issue #597). `NDBaseModel.merge`
                # mutates self in place, so merged state merges into a deep copy of the existing match;
                # the copy is applied to `existing` only once the controller accepts it.
                if self.state == "merged" and existing_match is not None:
                    final_item = existing_match.model_copy(deep=True).merge(proposed_item)
                elif self.state == "merged":
                    final_item = proposed_item
                else:
                    final_item = final_candidate

                # Categorize by operation type
                if diff_status == "changed":
                    items_to_update.append(final_item)
                elif diff_status == "new":
                    items_to_create.append(final_item)

            except Exception as e:
                if identifier:
                    error_msg = f"Failed to process {identifier}: {e}"
                else:
                    error_msg = f"Failed to process: {e}"
                if not self.ignore_errors:
                    raise NDStateMachineError(error_msg) from e

        # The policy-required-on-create guard (issue #350) runs in manage_state, before the capability
        # preflight and before this method applies anything to self.existing (PR #362 review).

        # ``deploy: true`` is an execution-state request, not merely an intent
        # mutation request.  A previous run can have accepted the PUT/POST and
        # then failed to prove deployment convergence.  On a fresh retry the
        # intent is ``no_diff`` and would otherwise never be deployed again.
        # The base hook is a no-op; interface orchestrators preview these exact
        # resources and queue only those whose convergence is not proven.
        if items_with_no_diff:
            try:
                if self.model_orchestrator.reconcile_no_diff(items_with_no_diff) and (self.check_mode or not self.mutation_outcomes_deferred):
                    self.output.mark_changed()
            except Exception as e:
                # Reconciliation is the first runtime action. Planning never applies anything to ``self.existing``
                # (issue #597), so on failure ``after`` already describes the execution baseline; only the
                # error needs normalizing.
                self.output.assign(after=self.existing)
                raise NDStateMachineError(f"Failed to reconcile unchanged resources: {e}") from e

        # Execute updates: guarded description-only updates and family-qualified full policy updates go out in ND 4.3.1
        # bulk modify batches, everything else singular. Each item is applied to ``self.existing`` only once accepted
        # (issue #597): a failed singular update may still have been accepted by the controller before a later step failed
        # (the orchestrator reports it as ``_accepted_post_write_model``), and a failed bulk request answered with a 207 names
        # the accepted subset. Nothing is applied before acceptance, so no rollback is needed. ``previous_model`` is read
        # from the baseline so the orchestrator always sees the pre-run controller model, independent of apply order.
        pending_bulk: list[tuple[NDBaseModel, NDBaseModel | None, dict[str, Any], str]] = []

        def accepted_post_write(item: NDBaseModel) -> list[NDBaseModel]:
            # The orchestrator reports a PUT the controller accepted before a later step (member preview) failed. Honour it whether the
            # failure propagates or ``ignore_errors`` swallows it (PR #608 review); otherwise the accepted write vanishes from ``after``.
            post_write = getattr(self.model_orchestrator, "_accepted_post_write_model", None)
            if (
                post_write is not None
                and getattr(post_write, "switch_ip", None) == getattr(item, "switch_ip", None)
                and str(getattr(post_write, "interface_name", "")).casefold() == str(getattr(item, "interface_name", "")).casefold()
            ):
                return [post_write]
            return []

        def run_singular_update(item: NDBaseModel, previous: NDBaseModel | None) -> None:
            self._execute_operation(
                self.model_orchestrator.update,
                item,
                previous_model=previous,
                error_msg_prefix=f"Failed to update {item.get_identifier_value()}",
                mutation=(MutationOperation.UPDATE, (item,)),
                recover_accepted=lambda: accepted_post_write(item),
            )

        def flush_bulk() -> None:
            if not pending_bulk:
                return
            batch = list(pending_bulk)
            pending_bulk.clear()
            if len(batch) == 1:
                item, previous, _payload, _mode = batch[0]
                run_singular_update(item, previous)
                return
            orchestrator = self.model_orchestrator
            for item, previous, _payload, _mode in batch:
                orchestrator.prepare_bulk_modify_context(item, previous)
            recorded = orchestrator.rest_send.response_count

            def accepted_bulk_updates() -> list[NDBaseModel]:
                if orchestrator.rest_send.response_count <= recorded or orchestrator.rest_send.return_code != 207:
                    return []
                names = {
                    (payload["switchId"].casefold(), item.interface_name.casefold()): (payload["switchId"], item.interface_name)
                    for item, _previous, payload, _mode in batch
                }
                peer_switch_ids = {
                    (payload["switchId"].casefold(), item.interface_name.casefold()): payload["configData"]["networkOS"]["policy"]["peerSwitchId"]
                    for item, _previous, payload, _mode in batch
                    if str(payload.get("interfaceType") or "").casefold() == "vpc"
                }
                accepted_pairs, _exact = orchestrator._bulk_modify_classify_result_pairs(names, peer_switch_ids=peer_switch_ids)
                return [
                    item for item, _previous, payload, _mode in batch if (payload["switchId"].casefold(), item.interface_name.casefold()) in accepted_pairs
                ]

            batch_items = [item for item, _previous, _payload, _mode in batch]
            capture_outcomes = self.mutation_outcomes_deferred
            self._execute_operation(
                orchestrator.modify_bulk_prepared,
                [payload for _item, _previous, payload, _mode in batch],
                payload_orchestrators=[orchestrator for _item, _previous, _payload, _mode in batch],
                payload_models=batch_items,
                payload_modes=[mode for _item, _previous, _payload, mode in batch],
                error_msg_prefix=f"Failed to update {len(batch)} interfaces in bulk",
                mutation=(MutationOperation.UPDATE, batch_items),
                recover_accepted=None if capture_outcomes else accepted_bulk_updates,
                **({"capture_outcomes": True} if capture_outcomes else {}),
            )

        for item in items_to_update:
            previous = execution_baseline.get(item.get_identifier_value())
            payload = None
            mode = "description"
            prepare = getattr(self.model_orchestrator, "prepare_bulk_description_update", None)
            if not self.check_mode and not self.ignore_errors and callable(prepare):
                payload = prepare(item, previous)
            if payload is None and not self.check_mode and not self.ignore_errors:
                prepare_full = getattr(self.model_orchestrator, "prepare_bulk_full_update", None)
                if callable(prepare_full):
                    payload = prepare_full(item, previous)
                    mode = "full"
            if payload is not None:
                if pending_bulk and (
                    len(pending_bulk) >= 10000
                    or any(
                        previous_payload["switchId"] == payload["switchId"] and previous_item.interface_name.casefold() == item.interface_name.casefold()
                        for previous_item, _old, previous_payload, _mode in pending_bulk
                    )
                ):
                    flush_bulk()
                pending_bulk.append((item, previous, payload, mode))
                continue
            flush_bulk()
            run_singular_update(item, previous)
        flush_bulk()

        # Execute creates (bulk or individual); apply each only once accepted.
        if items_to_create:
            if self.supports_bulk_create:
                self._create_bulk_deferred(items_to_create)
            else:
                for item in items_to_create:
                    self._execute_operation(
                        self.model_orchestrator.create,
                        item,
                        error_msg_prefix=f"Failed to create {item.get_identifier_value()}",
                        mutation=(MutationOperation.CREATE, (item,)),
                    )

        # Log operation
        self.output.assign(after=self.existing)

    def _apply_accepted(self, items: Sequence[NDBaseModel]) -> None:
        """
        # Summary

        Record controller-accepted create/update items: apply each to `existing` (replace when the identifier is already present,
        else add) and add it to `sent`. Called only after an item's request succeeded, in check mode (a dry run reports intended
        state), or for the accepted subset of a failed bulk create (issue #597).

        ## Raises

        None
        """
        for item in items:
            if self.existing.get(item.get_identifier_value()) is not None:
                self.existing.replace(item)
            else:
                self.existing.add(item)
        if items:
            self.sent.add_many(list(items))

    def _create_bulk_deferred(self, items: list[NDBaseModel]) -> list[NDBaseModel]:
        """Run a bulk create and record the accepted subset from the result or recovery hook."""
        return self._execute_operation(
            self.model_orchestrator.create_bulk,
            items,
            error_msg_prefix="Failed to create in bulk",
            mutation=(MutationOperation.CREATE, items),
            recover_accepted=lambda: self._hook_result("accepted_mutations", items) or [],
        )

    def _warn_unsupported(self, collection) -> None:
        """Warn once per object whose type this module preserves read-only."""
        if not hasattr(self.module, "warn"):
            return
        for item in collection:
            if getattr(item, "is_unsupported_policy", False):
                self.module.warn(item.describe_unsupported_policy() + "; it is read-only and will not be modified or deleted by this module.")

    def _manage_override_deletions(self, plan: NDStatePlan | None = None) -> None:
        """Delete items not in proposed config for overridden state."""
        plan = plan or self._build_plan("overridden")
        self._delete_items(list(plan.deletes))

    def _manage_delete_state(self, plan: NDStatePlan | None = None) -> None:
        """Handle deleted state."""
        items_to_delete = []
        absent_items = []
        for proposed_item in self.proposed:
            existing_item = self.existing.get(proposed_item.get_identifier_value())
            if existing_item is None:
                absent_items.append(proposed_item)
                continue
            # An explicit delete that resolves to an unsupported object fails with a
            # focused message rather than blindly removing something we cannot model.
            if getattr(existing_item, "is_unsupported_policy", False):
                raise NDStateMachineError(existing_item.describe_unsupported_policy() + "; this module cannot delete it.")
            items_to_delete.append(existing_item)
        # Delete preflight also covers absent targets before deploy-recovery preview: a type-filtered
        # inventory must not let a named member or fabric-owned interface bypass the delete guards.
        # This runs before _delete_items, whose mutation is skipped in check mode.
        # Same error normalization as the create/update preflights in manage_state.
        try:
            self.model_orchestrator.preflight_delete([*items_to_delete, *absent_items])
        except NDStateMachineError:
            raise
        except Exception as e:
            raise NDStateMachineError(f"Preflight failed: {e}") from e
        if absent_items:
            try:
                if self.model_orchestrator.reconcile_absent_deletes(absent_items) and (self.check_mode or not self.mutation_outcomes_deferred):
                    self.output.mark_changed()
            except Exception as e:
                raise NDStateMachineError(f"Failed to reconcile absent deleted resources: {e}") from e
        self._delete_items(items_to_delete)

    def _delete_items(self, items: list[NDBaseModel]) -> None:
        """Record accepted deletions, batching singular removals into one collection update."""
        if not items:
            return

        if self.supports_bulk_delete:
            self._execute_operation(
                self.model_orchestrator.delete_bulk, items, error_msg_prefix="Failed to delete in bulk", mutation=(MutationOperation.DELETE, items)
            )
            return

        accepted: list[NDBaseModel] = []
        try:
            for item in items:
                self._execute_operation(
                    self.model_orchestrator.delete,
                    item,
                    error_msg_prefix=f"Failed to delete {item.get_identifier_value()}",
                    mutation=(MutationOperation.DELETE, (item,)),
                    record_accepted=accepted.extend,
                )
        finally:
            self._record_mutation_effects(MutationOperation.DELETE, accepted)

    def _apply_removed(self, accepted: Sequence[NDBaseModel]) -> None:
        """
        # Summary

        Record controller-accepted removals: add them to `removed` and drop them from `existing` (one index rebuild), then refresh
        `after`. Marks items as removed only after their API operation succeeded, mirroring `sent` (issue #597, final review).

        ## Raises

        None
        """
        self.removed.add_many(list(accepted))
        self.existing.delete_many([item.get_identifier_value() for item in accepted])
        self.output.assign(after=self.existing)

    def _hook_result(self, name: str, items: Sequence[NDBaseModel]) -> list[NDBaseModel] | None:
        """
        # Summary

        Call the orchestrator failure-path hook `name` (`accepted_mutations` or `unaccepted_removals`) with `items` and return its result
        as a list, or `None` when the hook itself raised. The hook failure is logged, never replaces the original error, and never raises
        from `reconcile_after_failure`; each caller decides what `None` means for its side (issue #597, final review): a failed
        `accepted_mutations` lookup applies nothing, a failed `unaccepted_removals` lookup restores every removal, so an uncertain
        controller state is always reported as the smaller change rather than claimed as done.

        ## Raises

        None
        """
        try:
            return list(getattr(self.model_orchestrator, name)(list(items)))
        except Exception:  # pylint: disable=broad-exception-caught
            log.exception("%s.%s hook failed; its answer is unknown", type(self.model_orchestrator).__name__, name)
            return None

    def reconcile_after_failure(self) -> None:
        """
        # Summary

        Restore to `existing` (reported as `after`) the removed items whose delete-side request the controller has not accepted, so a
        failure after `manage_state` (an interface orchestrator's `remove_pending`, whose `delete_bulk` only queues) does not report
        interfaces the controller still holds as gone (issue #597). The orchestrator's `unaccepted_removals` hook names them (interface
        orchestrators read their delete-side queues; the base default is none). Each is re-added from `before` and dropped from
        `removed`. When the hook raises, which removals the controller accepted is unknown, so every recorded removal is restored:
        a removal that did happen then reads as still present and a retry simply finds it gone, whereas reporting an unsent removal
        as done would mislead the caller. Idempotent and safe to call when nothing failed or nothing was removed. Called by
        `fail_from_exception`.

        ## Raises

        None
        """
        if len(self.removed) == 0:
            return
        unaccepted = self._hook_result("unaccepted_removals", list(self.removed))
        if unaccepted is None:
            unaccepted = list(self.removed)
        if not unaccepted:
            return
        unaccepted_keys = {item.get_identifier_value() for item in unaccepted}
        for key in unaccepted_keys:
            before_item = self.before.get(key)
            if before_item is not None and self.existing.get(key) is None:
                self.existing.add(deepcopy(before_item))
        still_removed = [item for item in self.removed if item.get_identifier_value() not in unaccepted_keys]
        self.removed = NDConfigCollection(model_class=self.model_class)
        self.removed.add_many(still_removed)
        self.output.assign(after=self.existing)
