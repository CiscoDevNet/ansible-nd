# Copyright: (c) 2026, Cisco Systems, Inc.
# GNU General Public License v3.0+ (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)

"""Focused attachment lifecycle tests for nd_manage_l3out."""

from types import SimpleNamespace

import pytest

from ansible_collections.cisco.nd.plugins.module_utils.models.l3out.l3out import (
    L3OutModel,
)
from ansible_collections.cisco.nd.plugins.modules.nd_manage_l3out import (
    _attachment_requests,
    _handle_attachments,
    _merge_attachment_output,
)


def _state(before, proposed, effects=None, action=None, sent=None):
    orchestrator = SimpleNamespace(
        attachment_effects=effects or {},
        set_attachments=action or (lambda requests: {"results": requests}),
    )
    return SimpleNamespace(
        before=[L3OutModel(**item) for item in before],
        existing=[L3OutModel(**item) for item in before],
        proposed=[L3OutModel(**item) for item in proposed],
        sent=[L3OutModel(**item) for item in (sent or [])],
        model_orchestrator=orchestrator,
    )


def test_attachment_requests_use_writes_observed_and_in_run_state() -> None:
    state = _state(
        before=[
            {"name": "same", "attach": True},
            {"name": "detach", "attach": True},
            {"name": "restored", "attach": True},
            {"name": "written-false", "attach": True},
        ],
        proposed=[
            {"name": "same", "attach": True},
            {"name": "detach", "attach": False},
            {"name": "new-false", "attach": False},
            {"name": "new-true", "attach": True},
            {"name": "restored", "attach": True},
            {"name": "written-false", "attach": False},
        ],
        effects={"restored": True},
        sent=[
            {"name": "same", "attach": True},
            {"name": "restored", "attach": True},
            {"name": "written-false", "attach": False},
        ],
    )

    assert _attachment_requests(state) == [
        {"name": "same", "attach": True},
        {"name": "detach", "attach": False},
        {"name": "new-true", "attach": True},
    ]


def test_attachment_check_mode_replans_attach_after_definition_update() -> None:
    state = _state(
        before=[{"name": "one", "attach": True}],
        proposed=[{"name": "one", "attach": True}],
        sent=[{"name": "one", "attach": True}],
    )

    assert _handle_attachments(state, check_mode=True) == {
        "attachment_changed": True,
        "attachment_results": [{"name": "one", "attach": True}],
    }
    assert state.existing[0].attach is True


def test_attachment_request_survives_shared_proposed_and_existing_models() -> None:
    calls = []
    state = _state(
        before=[{"name": "one", "attach": True}],
        proposed=[{"name": "one", "attach": True}],
        effects={"one": False},
        action=lambda requests: calls.append(requests)
        or {"results": [{"name": "one", "status": "success"}]},
    )
    # NDStateMachine may expose the same model objects through proposed and
    # existing after a definition write. Reset projection must not erase the
    # caller's explicit attach=true before requests are planned.
    state.existing = state.proposed

    assert _handle_attachments(state, check_mode=False) == {
        "attachment_changed": True,
        "attachment_results": [{"name": "one", "status": "success"}],
    }
    assert calls == [[{"name": "one", "attach": True}]]
    assert state.existing[0].attach is True


def test_attachment_failure_is_fatal() -> None:
    def fail(_requests):
        raise RuntimeError("attachment rejected")

    state = _state(
        before=[{"name": "one", "attach": False}],
        proposed=[{"name": "one", "attach": True}],
        action=fail,
    )

    with pytest.raises(RuntimeError, match="attachment rejected"):
        _handle_attachments(state, check_mode=False)


def test_attachment_failure_preserves_confirmed_definition_reset() -> None:
    def fail(_requests):
        raise RuntimeError("attachment rejected")

    state = _state(
        before=[{"name": "one", "attach": True}],
        proposed=[{"name": "one", "attach": True}],
        sent=[{"name": "one", "attach": True}],
        effects={"one": False},
        action=fail,
    )

    with pytest.raises(RuntimeError, match="attachment rejected"):
        _handle_attachments(state, check_mode=False)

    assert state.existing[0].attach is False


def test_attachment_check_mode_reports_only_real_transition() -> None:
    state = _state(
        before=[{"name": "one", "attach": False}],
        proposed=[{"name": "one", "attach": True}],
    )

    assert _handle_attachments(state, check_mode=True) == {
        "attachment_changed": True,
        "attachment_results": [{"name": "one", "attach": True}],
    }
    assert state.existing[0].attach is True


def test_attachment_success_updates_after_and_preserves_controller_result() -> None:
    controller_result = {"name": "one", "status": "success", "message": "detached"}
    state = _state(
        before=[{"name": "one", "attach": True}],
        proposed=[{"name": "one", "attach": False}],
        action=lambda _requests: {"results": [controller_result]},
    )

    assert _handle_attachments(state, check_mode=False) == {
        "attachment_changed": True,
        "attachment_results": [controller_result],
    }
    assert state.existing[0].attach is False


def test_merge_attachment_output_reports_the_attachment_change() -> None:
    output = {"changed": False, "before": [], "after": []}

    _merge_attachment_output(
        output,
        {
            "attachment_changed": True,
            "attachment_results": [{"name": "one", "attach": True, "status": "success"}],
        },
    )

    assert output == {
        "changed": True,
        "before": [],
        "after": [],
        "attachment_changed": True,
        "attachment_results": [{"name": "one", "attach": True, "status": "success"}],
    }


def test_merge_attachment_output_omits_noop_metadata() -> None:
    output = {"changed": False}

    _merge_attachment_output(
        output,
        {"attachment_changed": False, "attachment_results": []},
    )

    assert output == {"changed": False}
