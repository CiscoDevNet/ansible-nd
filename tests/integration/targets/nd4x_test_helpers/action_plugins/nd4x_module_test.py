# -*- coding: utf-8 -*-

# Copyright: (c) 2026, Cisco Systems, Inc.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import annotations

import copy
import json
import re
import time
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

try:
    from jsonpath_ng.ext import parse

    HAS_JSONPATH_NG_PARSE = True
except ImportError:
    HAS_JSONPATH_NG_PARSE = False

from ansible.errors import AnsibleActionFail
from ansible.plugins.action import ActionBase


class ActionModule(ActionBase):
    """Run an ND 4.x module integration test with a common execution pattern."""

    TRANSFERS_FILES = False
    _supports_check_mode = True

    ALLOWED_ARGUMENTS = {
        "module",
        "state",
        "config",
        "common_args",
        "module_args",
        "expected",
        "check_mode",
        "check_mode_only",
        "check_mode_queries",
        "idempotency",
        "idempotency_retries",
        "idempotency_delay",
        "nd_queries",
    }

    ALLOWED_EXPECTED_PHASES = {
        "check_mode",
        "apply",
        "idempotency",
    }

    ALLOWED_PHASE_EXPECTATIONS = {
        "changed",
        "failed",
    }

    ALLOWED_ND_QUERY_ARGUMENTS = {
        "name",
        "path",
        "method",
        "expected_status",
        "expected_failed",
        "expect",
    }

    ALLOWED_CHECK_MODE_QUERY_ARGUMENTS = {
        "content",
        "ignore_keys",
        "method",
        "name",
        "path",
        "pagination",
        "expected_status",
        "unordered_paths",
    }

    ALLOWED_PAGINATION_ARGUMENTS = {
        "page_size",
        "collection_key",
        "max_pages",
    }

    ALLOWED_ND_EXPECTATION_ARGUMENTS = {
        "jsonpath",
        "exists",
        "equals",
    }

    def _reject_unknown_keys(self, value, allowed_keys, argument_name):
        unknown_keys = sorted(set(value) - allowed_keys)

        if unknown_keys:
            raise AnsibleActionFail("Unsupported keys in %s: %s" % (argument_name, ", ".join(unknown_keys)))

    def _parse_bool(self, value, argument_name):
        if isinstance(value, bool):
            return value

        if isinstance(value, int) and value in (0, 1):
            return bool(value)

        if isinstance(value, str):
            normalized = value.strip().lower()

            if normalized in ("true", "yes", "on", "1"):
                return True

            if normalized in ("false", "no", "off", "0"):
                return False

        raise AnsibleActionFail("Argument %s must be a boolean, got %r" % (argument_name, value))

    def _parse_int(self, value, argument_name):
        try:
            return int(value)
        except (TypeError, ValueError):
            raise AnsibleActionFail("Argument %s must be an integer, got %r" % (argument_name, value))

    def _parse_expected_status(self, value, argument_name):
        """Parse one or more acceptable HTTP statuses for a snapshot query."""
        if isinstance(value, list):
            if not value:
                raise AnsibleActionFail("Argument %s must be an integer or a non-empty list of integers, got %r" % (argument_name, value))

            return [
                self._parse_int(
                    status,
                    "%s[%s]" % (argument_name, status_index),
                )
                for status_index, status in enumerate(value)
            ]

        return self._parse_int(value, argument_name)

    def _validate_arguments(self, args):
        if not isinstance(args, dict):
            raise AnsibleActionFail("Action-plugin arguments must be a dictionary")

        self._reject_unknown_keys(
            args,
            self.ALLOWED_ARGUMENTS,
            "nd4x_module_test",
        )

        module_name = args.get("module")
        state = args.get("state")

        if not isinstance(module_name, str) or not module_name.strip():
            raise AnsibleActionFail("Argument module must be a non-empty string")

        # Ansible can materialize an omitted optional module argument as None.
        # Treat that the same as an absent state so the target module's own
        # default remains effective.
        if state is not None and (not isinstance(state, str) or not state.strip()):
            raise AnsibleActionFail("Argument state must be a non-empty string when provided")

        for name in ("common_args", "module_args", "expected"):
            value = args.get(name, {})

            if not isinstance(value, dict):
                raise AnsibleActionFail("Argument %s must be a dictionary" % name)

        nd_queries = args.get("nd_queries", [])

        if not isinstance(nd_queries, list):
            raise AnsibleActionFail("Argument nd_queries must be a list")

        check_mode_queries = args.get("check_mode_queries", [])

        if not isinstance(check_mode_queries, list):
            raise AnsibleActionFail("Argument check_mode_queries must be a list")

    def _normalize_expected(self, expected):
        self._reject_unknown_keys(
            expected,
            self.ALLOWED_EXPECTED_PHASES,
            "expected",
        )

        normalized = {}

        for phase_name, phase_expectation in expected.items():
            if not isinstance(phase_expectation, dict):
                raise AnsibleActionFail("Argument expected.%s must be a dictionary" % phase_name)

            self._reject_unknown_keys(
                phase_expectation,
                self.ALLOWED_PHASE_EXPECTATIONS,
                "expected.%s" % phase_name,
            )

            normalized[phase_name] = {}

            if "changed" in phase_expectation:
                normalized[phase_name]["changed"] = self._parse_bool(
                    phase_expectation["changed"],
                    "expected.%s.changed" % phase_name,
                )

            if "failed" in phase_expectation:
                normalized[phase_name]["failed"] = self._parse_bool(
                    phase_expectation["failed"],
                    "expected.%s.failed" % phase_name,
                )

        return normalized

    def _validate_check_mode_queries(self, check_mode_queries):
        for query_index, query in enumerate(check_mode_queries):
            if not isinstance(query, dict):
                raise AnsibleActionFail("check_mode_queries[%s] must be a dictionary" % query_index)

            self._reject_unknown_keys(
                query,
                self.ALLOWED_CHECK_MODE_QUERY_ARGUMENTS,
                "check_mode_queries[%s]" % query_index,
            )

            path = query.get("path")

            if not isinstance(path, str) or not path.strip():
                raise AnsibleActionFail("check_mode_queries[%s].path must be a non-empty string" % query_index)

            method = query.get("method", "get")
            if not isinstance(method, str) or method.lower() not in {"get", "post"}:
                raise AnsibleActionFail("check_mode_queries[%s].method must be get or post" % query_index)

            content = query.get("content")
            if content is not None and not isinstance(content, dict):
                raise AnsibleActionFail("check_mode_queries[%s].content must be a dictionary" % query_index)

            if "expected_status" in query:
                self._parse_expected_status(
                    query["expected_status"],
                    "check_mode_queries[%s].expected_status" % query_index,
                )

            pagination = query.get("pagination")
            if pagination is not None:
                if not isinstance(pagination, dict):
                    raise AnsibleActionFail("check_mode_queries[%s].pagination must be a dictionary" % query_index)
                self._reject_unknown_keys(
                    pagination,
                    self.ALLOWED_PAGINATION_ARGUMENTS,
                    "check_mode_queries[%s].pagination" % query_index,
                )
                page_size = self._parse_int(
                    pagination.get("page_size"),
                    "check_mode_queries[%s].pagination.page_size" % query_index,
                )
                if page_size <= 0:
                    raise AnsibleActionFail("check_mode_queries[%s].pagination.page_size must be greater than zero" % query_index)
                collection_key = pagination.get("collection_key")
                if not isinstance(collection_key, str) or not collection_key.strip():
                    raise AnsibleActionFail("check_mode_queries[%s].pagination.collection_key must be a non-empty string" % query_index)
                max_pages = self._parse_int(
                    pagination.get("max_pages", 10000),
                    "check_mode_queries[%s].pagination.max_pages" % query_index,
                )
                if max_pages <= 0:
                    raise AnsibleActionFail("check_mode_queries[%s].pagination.max_pages must be greater than zero" % query_index)

            unordered_paths = query.get("unordered_paths", [])

            if not isinstance(unordered_paths, list):
                raise AnsibleActionFail("check_mode_queries[%s].unordered_paths must be a list" % query_index)

            for path_index, unordered_path in enumerate(unordered_paths):
                argument_name = "check_mode_queries[%s].unordered_paths[%s]" % (
                    query_index,
                    path_index,
                )

                if not isinstance(unordered_path, str):
                    raise AnsibleActionFail("%s must be a JSON pointer string" % argument_name)

                if unordered_path and not unordered_path.startswith("/"):
                    raise AnsibleActionFail("%s must be an empty string or start with '/'" % argument_name)

                if any(
                    token == "~" and (index + 1 == len(unordered_path) or unordered_path[index + 1] not in "01") for index, token in enumerate(unordered_path)
                ):
                    raise AnsibleActionFail("%s contains an invalid JSON pointer escape" % argument_name)

            ignore_keys = query.get("ignore_keys", [])

            if not isinstance(ignore_keys, list):
                raise AnsibleActionFail("check_mode_queries[%s].ignore_keys must be a list" % query_index)

            for key_index, key in enumerate(ignore_keys):
                if not isinstance(key, str) or not key.strip():
                    raise AnsibleActionFail("check_mode_queries[%s].ignore_keys[%s] must " "be a non-empty string" % (query_index, key_index))

    def _prepare_check_mode_queries(self, check_mode_queries):
        prepared_queries = []

        for query_index, query in enumerate(check_mode_queries):
            prepared_queries.append(
                {
                    "content": query.get("content"),
                    "method": query.get("method", "get").lower(),
                    "name": query.get("name"),
                    "path": self._templar.template(query["path"]),
                    "expected_status": self._parse_expected_status(
                        query.get("expected_status", 200),
                        "check_mode_queries[%s].expected_status" % query_index,
                    ),
                    "unordered_paths": list(query.get("unordered_paths", [])),
                    "ignore_keys": sorted(
                        {
                            key.strip()
                            for key in query.get(
                                "ignore_keys",
                                [],
                            )
                        }
                    ),
                    "pagination": (
                        {
                            "page_size": self._parse_int(query["pagination"]["page_size"], "pagination.page_size"),
                            "collection_key": query["pagination"]["collection_key"].strip(),
                            "max_pages": self._parse_int(query["pagination"].get("max_pages", 10000), "pagination.max_pages"),
                        }
                        if query.get("pagination") is not None
                        else None
                    ),
                }
            )

        return prepared_queries

    def _validate_nd_queries(self, nd_queries):
        for query_index, query in enumerate(nd_queries):
            if not isinstance(query, dict):
                raise AnsibleActionFail("nd_queries[%s] must be a dictionary" % query_index)

            self._reject_unknown_keys(
                query,
                self.ALLOWED_ND_QUERY_ARGUMENTS,
                "nd_queries[%s]" % query_index,
            )

            path = query.get("path")

            if not isinstance(path, str) or not path.strip():
                raise AnsibleActionFail("nd_queries[%s].path must be a non-empty string" % query_index)

            if "expected_failed" in query:
                self._parse_bool(
                    query["expected_failed"],
                    "nd_queries[%s].expected_failed" % query_index,
                )

            expectations = query.get("expect", [])

            if not isinstance(expectations, list):
                raise AnsibleActionFail("nd_queries[%s].expect must be a list" % query_index)

            for expectation_index, expectation in enumerate(expectations):
                if not isinstance(expectation, dict):
                    raise AnsibleActionFail("nd_queries[%s].expect[%s] must be a dictionary" % (query_index, expectation_index))

                self._reject_unknown_keys(
                    expectation,
                    self.ALLOWED_ND_EXPECTATION_ARGUMENTS,
                    "nd_queries[%s].expect[%s]" % (query_index, expectation_index),
                )

                expression = expectation.get("jsonpath")

                if not isinstance(expression, str) or not expression.strip():
                    raise AnsibleActionFail("nd_queries[%s].expect[%s].jsonpath " "must be a non-empty string" % (query_index, expectation_index))

                if "exists" in expectation:
                    self._parse_bool(
                        expectation["exists"],
                        "nd_queries[%s].expect[%s].exists" % (query_index, expectation_index),
                    )

    def run(self, tmp=None, task_vars=None):
        if task_vars is None:
            task_vars = {}

        result = super(ActionModule, self).run(tmp, task_vars)
        del tmp

        args = self._task.args.copy()
        self._validate_arguments(args)

        module_name = args.get("module")
        state = args.get("state")
        self._harness_state = state
        config = args.get("config")
        common_args = args.get("common_args", {})
        module_args = args.get("module_args", {})

        expected = self._normalize_expected(args.get("expected", {}))

        run_check_mode = self._parse_bool(
            args.get("check_mode", True),
            "check_mode",
        )

        check_mode_only = self._parse_bool(
            args.get("check_mode_only", False),
            "check_mode_only",
        )

        run_idempotency = self._parse_bool(
            args.get("idempotency", True),
            "idempotency",
        )

        idempotency_retries = self._parse_int(
            args.get("idempotency_retries", 1),
            "idempotency_retries",
        )

        idempotency_delay = self._parse_int(
            args.get("idempotency_delay", 0),
            "idempotency_delay",
        )

        check_mode_queries = args.get("check_mode_queries", [])
        self._validate_check_mode_queries(check_mode_queries)

        prepared_check_mode_queries = self._prepare_check_mode_queries(check_mode_queries)

        nd_queries = args.get("nd_queries", [])
        self._validate_nd_queries(nd_queries)

        if idempotency_retries < 1:
            raise AnsibleActionFail("Argument idempotency_retries must be at least 1, got %r" % idempotency_retries)

        if idempotency_delay < 0:
            raise AnsibleActionFail("Argument idempotency_delay must be at least 0, got %r" % idempotency_delay)

        if check_mode_only and not run_check_mode:
            raise AnsibleActionFail("Argument check_mode_only requires check_mode=true")

        # Automatically require the second run to be unchanged.
        if run_idempotency:
            idempotency_expected = expected.setdefault(
                "idempotency",
                {},
            )

            if "changed" in idempotency_expected and idempotency_expected["changed"] is not False:
                raise AnsibleActionFail("expected.idempotency.changed must be false " + "when idempotency is enabled")

            idempotency_expected["changed"] = False
            idempotency_expected.setdefault("failed", False)

        # Unless explicitly overridden, every executed phase must succeed.
        expected.setdefault("check_mode", {}).setdefault(
            "failed",
            False,
        )
        expected.setdefault("apply", {}).setdefault(
            "failed",
            False,
        )

        final_module_args = {}
        final_module_args.update(common_args)
        final_module_args.update(module_args)
        # Preserve the target module's own default when the harness caller
        # intentionally omits state.  A supplied state is still passed
        # explicitly after validation above.
        if state is not None:
            final_module_args["state"] = state

        if config is not None:
            final_module_args["config"] = config

        check_mode_result = None
        check_mode_query_results = []
        first_run_result = None
        second_run_result = None
        idempotency_results = []
        idempotency_attempts = 0
        nd_query_results = []

        play_context = getattr(
            self,
            "_play_context",
            None,
        )
        global_check_mode = bool(getattr(play_context, "check_mode", False))

        if check_mode_queries and not global_check_mode and not run_check_mode:
            raise AnsibleActionFail("Argument check_mode_queries requires check_mode=true")

        original_check_mode = self._task.check_mode

        try:
            if global_check_mode:
                # Ansible was started with --check. Run only the
                # predictive check-mode phase.

                (
                    check_mode_result,
                    check_mode_query_results,
                ) = self._run_check_mode_phase(
                    module_name=module_name,
                    module_args=final_module_args,
                    check_mode_queries=prepared_check_mode_queries,
                    task_vars=task_vars,
                )

                self._assert_phase(
                    phase_name="check_mode",
                    module_result=check_mode_result,
                    phase_expectation=expected.get(
                        "check_mode",
                        {"failed": False},
                    ),
                    check_mode_result=check_mode_result,
                    first_run_result=None,
                    second_run_result=None,
                    idempotency_attempts=0,
                )

            else:
                # Optional internal predictive phase.
                if run_check_mode:
                    (
                        check_mode_result,
                        check_mode_query_results,
                    ) = self._run_check_mode_phase(
                        module_name=module_name,
                        module_args=final_module_args,
                        check_mode_queries=prepared_check_mode_queries,
                        task_vars=task_vars,
                    )

                    self._assert_phase(
                        phase_name="check_mode",
                        module_result=check_mode_result,
                        phase_expectation=expected.get(
                            "check_mode",
                            {"failed": False},
                        ),
                        check_mode_result=check_mode_result,
                        first_run_result=None,
                        second_run_result=None,
                        idempotency_attempts=0,
                    )

                if check_mode_only:
                    result.update(
                        {
                            "changed": bool(check_mode_result and check_mode_result.get("changed", False)),
                            "check_mode_result": check_mode_result,
                            "check_mode_query_results": check_mode_query_results,
                            "first_run_result": None,
                            "second_run_result": None,
                            "idempotency_results": [],
                            "idempotency_attempts": 0,
                            "nd_query_results": [],
                        }
                    )
                    return result

                # First and only initial real application.
                self._task.check_mode = False

                first_run_result = self._run_target_module(
                    module_name=module_name,
                    module_args=final_module_args,
                    task_vars=task_vars,
                )

                self._assert_phase(
                    phase_name="apply",
                    module_result=first_run_result,
                    phase_expectation=expected.get(
                        "apply",
                        {"failed": False},
                    ),
                    check_mode_result=check_mode_result,
                    first_run_result=first_run_result,
                    second_run_result=None,
                    idempotency_attempts=0,
                )

                # Retry idempotency until the expected result is reached or
                # the configured attempt limit is exhausted.
                if run_idempotency and not bool(first_run_result.get("failed", False)):
                    for attempt_index in range(idempotency_retries):
                        if attempt_index > 0 and idempotency_delay:
                            time.sleep(idempotency_delay)

                        second_run_result = self._run_target_module(
                            module_name=module_name,
                            module_args=final_module_args,
                            task_vars=task_vars,
                        )
                        idempotency_results.append(second_run_result)
                        idempotency_attempts += 1

                        if self._phase_matches_expectation(
                            second_run_result,
                            expected["idempotency"],
                        ):
                            break

                    self._assert_phase(
                        phase_name="idempotency",
                        module_result=second_run_result,
                        phase_expectation=expected["idempotency"],
                        check_mode_result=check_mode_result,
                        first_run_result=first_run_result,
                        second_run_result=second_run_result,
                        idempotency_attempts=idempotency_attempts,
                        idempotency_results=idempotency_results,
                    )

                # REST validation is performed only after a real apply.
                if nd_queries and not bool(first_run_result.get("failed", False)):
                    try:
                        nd_query_results = self._run_nd_queries(
                            nd_queries=nd_queries,
                            task_vars=task_vars,
                        )
                    except AnsibleActionFail as query_error:
                        raise AnsibleActionFail(
                            "%s\nApply result: %s"
                            % (
                                query_error,
                                json.dumps(
                                    self._summarize_module_result(first_run_result),
                                    sort_keys=True,
                                    default=str,
                                ),
                            )
                        )

        finally:
            self._task.check_mode = original_check_mode

        reported_result = check_mode_result if global_check_mode else first_run_result
        reported_changed = bool(reported_result and reported_result.get("changed", False))
        if global_check_mode:
            reported_changed = self._phase_changed("check_mode", reported_result)
        else:
            reported_changed = self._phase_changed("apply", reported_result)
            if first_run_result is not None:
                first_run_result = dict(first_run_result)
                first_run_result["changed"] = reported_changed
        result.update(
            {
                "changed": reported_changed,
                "check_mode_result": check_mode_result,
                "check_mode_query_results": check_mode_query_results,
                "first_run_result": first_run_result,
                "second_run_result": second_run_result,
                "idempotency_results": idempotency_results,
                "idempotency_attempts": idempotency_attempts,
                "nd_query_results": nd_query_results,
            }
        )

        return result

    def _normalize_snapshot(
        self,
        value,
        unordered_paths=None,
        ignore_keys=None,
        path=(),
    ):
        if unordered_paths is None:
            unordered_paths = ()
        elif isinstance(unordered_paths, list):
            unordered_paths = tuple(tuple(pointer.split("/")[1:]) if pointer else () for pointer in unordered_paths)

        if ignore_keys is None:
            ignore_keys = frozenset()
        elif not isinstance(ignore_keys, frozenset):
            ignore_keys = frozenset(ignore_keys)

        if isinstance(value, dict):
            return {
                key: self._normalize_snapshot(
                    value[key],
                    unordered_paths=unordered_paths,
                    ignore_keys=ignore_keys,
                    path=path + (str(key).replace("~", "~0").replace("/", "~1"),),
                )
                for key in sorted(value)
                if key not in ignore_keys
            }

        if isinstance(value, list):
            unordered = any(
                len(pointer) == len(path) and all(expected == "*" or expected == actual for expected, actual in zip(pointer, path))
                for pointer in unordered_paths
            )
            normalized = [
                self._normalize_snapshot(
                    item,
                    unordered_paths=unordered_paths,
                    ignore_keys=ignore_keys,
                    path=path + (str(index),),
                )
                for index, item in enumerate(value)
            ]

            if unordered:
                normalized = sorted(
                    normalized,
                    key=lambda item: json.dumps(
                        item,
                        sort_keys=True,
                        separators=(",", ":"),
                        default=str,
                    ),
                )

            return normalized

        return value

    def _first_snapshot_difference(
        self,
        before,
        after,
        path="$",
    ):
        if type(before) is not type(after):
            return path, before, after

        if isinstance(before, dict):
            all_keys = sorted(set(before) | set(after))

            for key in all_keys:
                key_path = "%s[%s]" % (
                    path,
                    json.dumps(key),
                )

                if key not in before:
                    return key_path, "<missing>", after[key]

                if key not in after:
                    return key_path, before[key], "<missing>"

                difference = self._first_snapshot_difference(
                    before[key],
                    after[key],
                    path=key_path,
                )

                if difference is not None:
                    return difference

            return None

        if isinstance(before, list):
            if len(before) != len(after):
                return "%s.length" % path, len(before), len(after)

            for item_index, (before_item, after_item) in enumerate(zip(before, after)):
                difference = self._first_snapshot_difference(
                    before_item,
                    after_item,
                    path="%s[%s]" % (path, item_index),
                )

                if difference is not None:
                    return difference

            return None

        if before != after:
            return path, before, after

        return None

    def _format_snapshot_value(self, value):
        formatted = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )

        if len(formatted) > 300:
            return "%s..." % formatted[:297]

        return formatted

    def _capture_check_mode_snapshots(
        self,
        queries,
        task_vars,
    ):
        snapshots = []

        for query in queries:
            query_label = query.get("name") or query["path"]
            pagination = query.get("pagination")
            page_size = pagination["page_size"] if pagination else None
            max_pages = pagination["max_pages"] if pagination else 1
            collection_key = pagination["collection_key"] if pagination else None
            combined_rows = []
            first_current = None
            actual_status = None

            for page_index in range(max_pages):
                page_path = query["path"]
                if pagination:
                    page_path = self._pagination_path(query["path"], page_size, page_index * page_size)
                original_check_mode = self._task.check_mode

                try:
                    # nd_rest skips its HTTP request when it receives
                    # check mode. Temporarily disable check mode so this
                    # Read-only snapshot queries must actually query the controller.
                    self._task.check_mode = False

                    module_args = {
                        "path": page_path,
                        "method": query.get("method", "get"),
                    }
                    if query.get("content") is not None:
                        module_args["content"] = query["content"]

                    query_result = self._execute_module(
                        module_name="cisco.nd.nd_rest",
                        module_args=module_args,
                        task_vars=task_vars,
                    )
                finally:
                    self._task.check_mode = original_check_mode

                actual_status = query_result.get("status")
                expected_status = query["expected_status"]
                expected_statuses = expected_status if isinstance(expected_status, list) else [expected_status]

                if actual_status is None:
                    raise AnsibleActionFail("Check-mode snapshot query %s did not return a status" % query_label)

                try:
                    status_matches = int(actual_status) in [int(status) for status in expected_statuses]
                except (TypeError, ValueError):
                    raise AnsibleActionFail("Check-mode snapshot query %s returned invalid status %s" % (query_label, actual_status))

                if not status_matches:
                    if query_result.get("failed", False):
                        raise AnsibleActionFail("Check-mode snapshot query %s failed: %s" % (query_label, query_result.get("msg", "unknown error")))
                    raise AnsibleActionFail("Check-mode snapshot query %s expected status %s but got %s" % (query_label, expected_status, actual_status))

                if pagination and int(actual_status) == 404 and 404 in [int(status) for status in expected_statuses]:
                    # Some ND collection endpoints report an empty collection
                    # as 404 instead of returning current.<collection_key>:
                    # []. Treat that response as an empty terminal page only
                    # when the caller explicitly allows 404 and pagination is
                    # configured for a collection.
                    break

                if "current" not in query_result:
                    raise AnsibleActionFail("Check-mode snapshot query %s did not return current state" % query_label)

                current = query_result["current"]
                if not pagination:
                    remaining = self._snapshot_remaining(current, query_result)
                    if remaining is not None and remaining > 0:
                        raise AnsibleActionFail(
                            "Check-mode snapshot query %s reports %s remaining records but pagination is not configured" % (query_label, remaining)
                        )
                    first_current = current
                    break
                if not isinstance(current, dict) or not isinstance(current.get(collection_key), list):
                    raise AnsibleActionFail("Check-mode snapshot query %s expected current.%s to be a list" % (query_label, collection_key))
                if first_current is None:
                    first_current = current
                rows = current[collection_key]
                combined_rows.extend(rows)
                if len(rows) < page_size:
                    break
            else:
                raise AnsibleActionFail("Check-mode snapshot query %s reached pagination.max_pages=%s without a final short page" % (query_label, max_pages))

            if pagination:
                first_current = {collection_key: combined_rows}

            normalized_snapshot = self._normalize_snapshot(first_current, unordered_paths=query["unordered_paths"], ignore_keys=query["ignore_keys"])

            snapshots.append(
                {
                    "name": query.get("name"),
                    "path": query["path"],
                    "status": actual_status,
                    "snapshot": normalized_snapshot,
                }
            )

        return snapshots

    @staticmethod
    def _snapshot_remaining(current, query_result):
        """Return explicit remaining-row metadata from an unpaginated response."""
        candidates = []
        for response in (current, query_result):
            if not isinstance(response, dict):
                continue
            candidates.append(response)
            for metadata_key in ("meta", "metadata"):
                metadata = response.get(metadata_key)
                if isinstance(metadata, dict):
                    candidates.append(metadata)
                    counts = metadata.get("counts")
                    if isinstance(counts, dict):
                        candidates.append(counts)

        remaining = next((candidate["remaining"] for candidate in candidates if "remaining" in candidate), None)
        if remaining is None:
            return None

        try:
            return int(remaining)
        except (TypeError, ValueError):
            raise AnsibleActionFail("Check-mode snapshot query returned invalid remaining count %s" % remaining)

    @staticmethod
    def _pagination_path(path, page_size, offset):
        """Set max/offset on a list endpoint while preserving other query parameters."""
        parsed = urlsplit(path)
        query = [(key, value) for key, value in parse_qsl(parsed.query, keep_blank_values=True) if key not in ("max", "offset")]
        query.extend((("max", str(page_size)), ("offset", str(offset))))
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(query), parsed.fragment))

    def _assert_check_mode_snapshots_unchanged(
        self,
        before_snapshots,
        after_snapshots,
    ):
        if len(before_snapshots) != len(after_snapshots):
            raise AnsibleActionFail(
                "Check-mode snapshot count changed from %s to %s"
                % (
                    len(before_snapshots),
                    len(after_snapshots),
                )
            )

        comparison_results = []

        for before, after in zip(
            before_snapshots,
            after_snapshots,
        ):
            before_path = before.get("path")
            after_path = after.get("path")
            query_label = before.get("name") or before_path

            if before_path != after_path:
                raise AnsibleActionFail(
                    "Check-mode snapshot query path changed "
                    "from %s to %s"
                    % (
                        before_path,
                        after_path,
                    )
                )

            if before.get("status") != after.get("status"):
                raise AnsibleActionFail(
                    "Controller response status changed during predictive "
                    "check mode for query %s: before=%s, after=%s"
                    % (
                        query_label,
                        before.get("status"),
                        after.get("status"),
                    )
                )

            unchanged = before["snapshot"] == after["snapshot"]

            comparison_results.append(
                {
                    "name": before.get("name"),
                    "path": before_path,
                    "before_status": before.get("status"),
                    "after_status": after.get("status"),
                    "unchanged": unchanged,
                }
            )

            if not unchanged:
                difference = self._first_snapshot_difference(
                    before["snapshot"],
                    after["snapshot"],
                )
                difference_message = ""

                if difference is not None:
                    difference_path, before_value, after_value = difference
                    difference_message = " First difference at %s: before=%s, after=%s." % (
                        difference_path,
                        self._format_snapshot_value(before_value),
                        self._format_snapshot_value(after_value),
                    )

                raise AnsibleActionFail(
                    "Controller state changed during predictive "
                    "check mode for query %s. Real apply was "
                    "not executed.%s" % (query_label, difference_message)
                )

        return comparison_results

    def _run_check_mode_phase(
        self,
        module_name,
        module_args,
        check_mode_queries,
        task_vars,
    ):
        original_check_mode = self._task.check_mode
        check_mode_result = None
        comparison_results = []

        try:
            # Capture controller state before predictive execution.
            before_snapshots = self._capture_check_mode_snapshots(
                check_mode_queries,
                task_vars,
            )

            # Enable predictive check mode for the target module.
            self._task.check_mode = True

            try:
                check_mode_result = self._run_target_module(
                    module_name=module_name,
                    module_args=module_args,
                    task_vars=task_vars,
                )
            finally:
                # Always capture controller state after predictive
                # execution, even if the target module raises.
                after_snapshots = self._capture_check_mode_snapshots(
                    check_mode_queries,
                    task_vars,
                )

                comparison_results = self._assert_check_mode_snapshots_unchanged(
                    before_snapshots,
                    after_snapshots,
                )
        finally:
            # Restore the state that existed before this helper ran.
            self._task.check_mode = original_check_mode

        return check_mode_result, comparison_results

    def _run_target_module(
        self,
        module_name,
        module_args,
        task_vars,
    ):
        return self._execute_module(
            module_name=module_name,
            module_args=module_args,
            task_vars=task_vars,
        )

    def _run_nd_queries(self, nd_queries, task_vars):
        results = []

        for query in nd_queries:
            if not isinstance(query, dict):
                raise AnsibleActionFail("Each nd_queries entry must be a dictionary")

            name = query.get("name")
            path = query.get("path")
            method = query.get("method", "get")
            expected_status = query.get("expected_status")
            expected_failed = self._parse_bool(
                query.get("expected_failed", False),
                "nd_queries.expected_failed",
            )

            if not path:
                raise AnsibleActionFail("Each nd_queries entry must include path")

            rendered_path = self._templar.template(path)

            query_result = self._execute_module(
                module_name="cisco.nd.nd_rest",
                module_args={
                    "path": rendered_path,
                    "method": method,
                },
                task_vars=task_vars,
            )

            query_label = name or rendered_path
            actual_failed = bool(query_result.get("failed", False))
            actual_status = query_result.get("status")

            if expected_status is not None:
                if actual_status is None:
                    raise AnsibleActionFail("ND query %s expected status %s but the result did not contain a status" % (query_label, expected_status))

                try:
                    status_matches = int(actual_status) == int(expected_status)
                except (TypeError, ValueError):
                    raise AnsibleActionFail("ND query %s returned invalid status %s" % (query_label, actual_status))

                if not status_matches:
                    raise AnsibleActionFail("ND query %s expected status %s but got %s" % (query_label, expected_status, actual_status))
            if actual_failed != expected_failed:
                raise AnsibleActionFail("ND query %s expected failed=%s but got failed=%s" % (query_label, expected_failed, actual_failed))

            if not expected_failed:
                self._assert_nd_query_expectations(query, query_result)

            results.append(
                {
                    "name": name,
                    "path": rendered_path,
                    "method": method,
                    "status": actual_status,
                    "failed": actual_failed,
                    "result": query_result,
                }
            )

        return results

    def _assert_nd_query_expectations(self, query, query_result):
        expectations = query.get("expect", [])

        if not isinstance(expectations, list):
            raise AnsibleActionFail("nd_queries expect must be a list")

        for expectation in expectations:
            if not isinstance(expectation, dict):
                raise AnsibleActionFail("Each nd_queries expectation must be a dictionary")

            expression = expectation.get("jsonpath")
            if not expression:
                raise AnsibleActionFail("Each nd_queries expectation must include jsonpath")

            values = self._jsonpath_values(query_result, expression)

            if "exists" in expectation:
                expected_exists = self._parse_bool(
                    expectation["exists"],
                    "nd_queries.expect.exists",
                )
                actual_exists = len(values) > 0

                if actual_exists != expected_exists:
                    raise AnsibleActionFail(
                        "ND query expectation failed for %s: expected exists=%s but got exists=%s" % (expression, expected_exists, actual_exists)
                    )

            if "equals" in expectation:
                expected_value = expectation["equals"]

                if not values:
                    raise AnsibleActionFail("ND query expectation failed for %s: no value found, expected %s" % (expression, expected_value))

                if values[0] != expected_value:
                    raise AnsibleActionFail("ND query expectation failed for %s: expected %s but got %s" % (expression, expected_value, values[0]))

    def _jsonpath_values(self, data, expression):
        if not HAS_JSONPATH_NG_PARSE:
            raise AnsibleActionFail("Cannot use JSONPath validation because the jsonpath-ng " + "Python library is not available")

        # ND may return interfaceName with different capitalization than the
        # canonical name accepted by the module. Normalize both the data and
        # literal interfaceName selectors so existence checks cannot miss a
        # real resource solely because of case.
        interface_name_selector = re.compile(r"(@\.interfaceName\s*==\s*)(['\"])(.*?)\2")
        if interface_name_selector.search(expression):
            expression = interface_name_selector.sub(
                lambda match: match.group(1) + match.group(2) + match.group(3).lower() + match.group(2),
                expression,
            )
            data = copy.deepcopy(data)
            self._lower_interface_names(data)

        try:
            jsonpath_expression = parse(expression)
        except Exception as exc:
            raise AnsibleActionFail("Invalid JSONPath expression %s: %s" % (expression, exc))
        return [match.value for match in jsonpath_expression.find(data)]

    def _lower_interface_names(self, value):
        if isinstance(value, dict):
            for key, child in value.items():
                if key == "interfaceName" and isinstance(child, str):
                    value[key] = child.lower()
                else:
                    self._lower_interface_names(child)
        elif isinstance(value, list):
            for child in value:
                self._lower_interface_names(child)

    def _has_unexpected_failure(self, module_result, expected):
        if module_result is None:
            return False

        expected_failed = bool(expected.get("failed", False))
        actual_failed = bool(module_result.get("failed", False))
        return actual_failed != expected_failed

    def _phase_matches_expectation(self, module_result, phase_expectation):
        for key in ("failed", "changed"):
            if key in phase_expectation:
                actual_value = bool(module_result.get(key, False))

                if actual_value != phase_expectation[key]:
                    return False

        return True

    def _predictive_changed(self, module_result, allow_proposed=False):
        """Infer a planned mutation from a module's predictive state output.

        Some existing collection modules intentionally report ``changed`` as
        false from their shared result aggregator even when a mutation was
        predicted or performed. The harness still needs to validate whether
        the module represented a mutation. A different module-reported
        ``before``/``after`` state is the authoritative signal for that
        purpose; controller snapshots separately verify check-mode safety.

        Args:
            module_result: Result dictionary returned by the target module.

        Returns:
            ``True`` when the module reports a change or its predictive
            before/after state differs; otherwise ``False``.
        """
        if not isinstance(module_result, dict):
            return False

        if bool(module_result.get("changed", False)):
            return True

        if bool(module_result.get("failed", False)):
            return False

        if "before" not in module_result or "after" not in module_result:
            return False

        before = self._normalize_snapshot(module_result.get("before"))
        after = self._normalize_snapshot(module_result.get("after"))
        if before != after:
            return True

        # A merged check-mode create can omit its after projection when the
        # desired description is intentionally empty.  A proposed entry is
        # sufficient to describe a planned check-mode mutation, but it is not
        # proof that a real apply succeeded.  The apply phase must therefore
        # rely on the module's changed flag or a before/after difference.
        return (
            allow_proposed
            and
            getattr(self, "_harness_state", None) == "merged"
            and not before
            and not after
            and bool(module_result.get("proposed"))
        )

    def _phase_changed(self, phase_name, module_result):
        """Return the harness-visible changed value for a phase."""
        actual_changed = bool(module_result and module_result.get("changed", False))
        if phase_name in ("check_mode", "apply") and not actual_changed:
            return self._predictive_changed(
                module_result,
                allow_proposed=phase_name == "check_mode",
            )
        return actual_changed

    def _assert_phase(
        self,
        phase_name,
        module_result,
        phase_expectation,
        check_mode_result,
        first_run_result,
        second_run_result,
        idempotency_attempts,
        idempotency_results=None,
    ):
        if module_result is None:
            raise AnsibleActionFail("Expected phase %s was not executed" % phase_name)

        if "failed" in phase_expectation:
            expected_failed = phase_expectation["failed"]
            actual_failed = bool(module_result.get("failed", False))

            if actual_failed != expected_failed:
                raise AnsibleActionFail(
                    self._format_expectation_failure(
                        message=(
                            "Expected %s failed=%s but got failed=%s"
                            % (
                                phase_name,
                                expected_failed,
                                actual_failed,
                            )
                        ),
                        check_mode_result=check_mode_result,
                        first_run_result=first_run_result,
                        second_run_result=second_run_result,
                        idempotency_attempts=idempotency_attempts,
                        idempotency_results=idempotency_results,
                    )
                )

        if "changed" in phase_expectation:
            expected_changed = phase_expectation["changed"]
            actual_changed = self._phase_changed(phase_name, module_result)

            if actual_changed != expected_changed:
                raise AnsibleActionFail(
                    self._format_expectation_failure(
                        message=(
                            "Expected %s changed=%s but got changed=%s"
                            % (
                                phase_name,
                                expected_changed,
                                actual_changed,
                            )
                        ),
                        check_mode_result=check_mode_result,
                        first_run_result=first_run_result,
                        second_run_result=second_run_result,
                        idempotency_attempts=idempotency_attempts,
                        idempotency_results=idempotency_results,
                    )
                )

    def _format_expectation_failure(
        self,
        message,
        check_mode_result,
        first_run_result,
        second_run_result,
        idempotency_attempts,
        idempotency_results=None,
    ):
        summary = {
            "idempotency_attempts": idempotency_attempts,
            "check_mode_result": self._summarize_module_result(check_mode_result),
            "first_run_result": self._summarize_module_result(first_run_result),
            "second_run_result": self._summarize_module_result(second_run_result),
        }

        if idempotency_results is not None:
            summary["idempotency_results"] = [self._summarize_module_result(attempt_result) for attempt_result in idempotency_results]

        return "%s\nRun summary: %s" % (message, json.dumps(summary, sort_keys=True))

    def _summarize_module_result(self, module_result):
        if module_result is None:
            return None

        summary = {
            "changed": bool(module_result.get("changed", False)),
            "failed": bool(module_result.get("failed", False)),
        }

        if module_result.get("msg"):
            summary["msg"] = module_result.get("msg")

        diff = module_result.get("diff")
        if isinstance(diff, list):
            summary["diff_count"] = len(diff)
        elif diff:
            summary["diff_present"] = True

        for key in ("before", "after", "proposed", "gathered"):
            value = module_result.get(key)
            if isinstance(value, list):
                summary["%s_count" % key] = len(value)
                summary["%s_items" % key] = [self._summarize_config_item(item) for item in value[:10]]
            elif value is not None:
                summary[key] = value

        before = module_result.get("before")
        proposed = module_result.get("proposed")
        if isinstance(before, list) and isinstance(proposed, list):
            summary["before_proposed_diff_paths"] = self._config_diff_paths(before, proposed)[:50]

        api_summary = self._summarize_api_details(module_result)
        if api_summary:
            summary["api"] = api_summary

        return summary

    def _summarize_api_details(self, module_result):
        """Keep API diagnostics useful without dumping full controller snapshots."""
        details = {}

        paths = module_result.get("api_paths")
        verbs = module_result.get("api_verbs")
        if isinstance(paths, list):
            details["paths"] = paths[:20]
        if isinstance(verbs, list):
            details["verbs"] = verbs[:20]

        responses = module_result.get("api_response")
        if isinstance(responses, list):
            details["responses"] = [self._summarize_api_record(response) for response in responses[:20]]

        results = module_result.get("api_result")
        if isinstance(results, list):
            details["results"] = [self._summarize_api_record(api_result) for api_result in results[:20]]

        return details

    def _summarize_api_record(self, value):
        """Summarize one API record, retaining status, IDs, and errors."""
        if not isinstance(value, dict):
            return value

        summary = {}
        for key in (
            "RETURN_CODE",
            "MESSAGE",
            "METHOD",
            "REQUEST_PATH",
            "status",
            "message",
            "policyId",
            "policy_id",
            "success",
            "found",
            "changed",
            "error",
            "nd_error",
            "failed_policies",
            "warning_policies",
            "policy_ids",
        ):
            if key in value:
                summary[key] = value[key]

        data = value.get("DATA")
        if isinstance(data, dict):
            data_summary = {}
            for key in ("status", "message", "error", "policyId", "policy_id", "policyIds", "policy_ids"):
                if key in data:
                    data_summary[key] = data[key]

            policies = data.get("policies")
            if isinstance(policies, list):
                data_summary["policy_count"] = len(policies)
                data_summary["policies"] = [self._summarize_api_record(policy) for policy in policies[:20]]

            if data_summary:
                summary["DATA"] = data_summary

        return summary

    def _config_diff_paths(self, before, proposed, path=""):
        """Return paths that differ between config snapshots without exposing values."""
        if isinstance(before, dict) and isinstance(proposed, dict):
            paths = []
            for key in sorted(set(before) | set(proposed), key=str):
                child_path = "%s/%s" % (path, key)
                if key not in before or key not in proposed:
                    paths.append(child_path)
                else:
                    paths.extend(self._config_diff_paths(before[key], proposed[key], child_path))
            return paths

        if isinstance(before, list) and isinstance(proposed, list):
            if len(before) != len(proposed):
                return [path or "/"]
            paths = []
            for index, (before_item, proposed_item) in enumerate(zip(before, proposed)):
                paths.extend(self._config_diff_paths(before_item, proposed_item, "%s/%s" % (path, index)))
            return paths

        return [] if before == proposed else [path or "/"]

    def _summarize_config_item(self, item):
        if not isinstance(item, dict):
            return item

        if "network_name" in item or "networkName" in item:

            def value_from(source, snake_case, camel_case):
                value = source.get(snake_case)
                return source.get(camel_case) if value is None else value

            l2_data = item.get("l2_data") or item.get("l2Data") or {}
            fabric_data = l2_data.get("fabric_data") or l2_data.get("fabricData") or {}

            def network_value(snake_case, camel_case, nested=None):
                value = value_from(item, snake_case, camel_case)
                if value is not None or nested is None:
                    return value
                return value_from(nested, snake_case, camel_case)

            return {
                "network_name": network_value("network_name", "networkName"),
                "network_id": network_value("network_id", "networkId"),
                "vlan_id": network_value("vlan_id", "vlanId"),
                "vlan_name": network_value("vlan_name", "vlanName", l2_data),
                "is_l2only": network_value("is_l2only", "isL2Only"),
                "layer": network_value("layer", "layer"),
                "enable_ir": network_value("enable_ir", "enableIr", fabric_data),
                "rt_auto": network_value("rt_auto", "rtAuto", l2_data),
                "deploy": item.get("deploy"),
                "deploy_type": network_value("deploy_type", "deployType"),
            }

        config_data = item.get("config_data") or item.get("configData") or {}
        network_os = config_data.get("network_os") or config_data.get("networkOS") or {}
        policy = network_os.get("policy") or {}

        return {
            "switch_ip": item.get("switch_ip") or item.get("switchIp"),
            "interface_name": item.get("interface_name") or item.get("interfaceName"),
            "interface_type": item.get("interface_type") or item.get("interfaceType"),
            "ip": policy.get("ip"),
            "vrf": policy.get("vrf") or policy.get("vrfInterface"),
            "policy_type": policy.get("policy_type") or policy.get("policyType"),
        }
