"""approvals.ask_in_local_turns.browser_exec: a local viewer's own turn gets the whole-script approval."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from approval import context as approval_context
from approval import gate as A
from gateway.session_context import clear_session_vars, set_session_vars
from tests.tools import test_browser_exec_approval as base

CODE, SESSION, _exec = base.CODE, base.SESSION, base._exec
# Pytest registers an imported fixture under this module's attribute name.
harness, manual, workspace = base.harness, base.manual, base.workspace


@pytest.fixture
def local_viewer(manual, monkeypatch, tmp_path):
    """A Desktop session's own turn with an approver attached; its card takes the next queued answer."""
    from gateway.session_authority import LiveSession
    from gateway.session_ingress import viewer_turn
    from gateway.session_policy import _ACTIVE_POLICY, SURFACES, LocalSessionPolicy

    monkeypatch.setenv("HERMES_EXEC_ASK", "1")
    answers, prompts = [], []

    def notify(data):
        prompts.append(data)
        with A._lock:
            entry = A._gateway_queues[SESSION][-1]
            entry.result = answers.pop(0)
            entry.event.set()

    with A._lock:
        A._gateway_notify_cbs[SESSION] = notify
    live = LiveSession(None, SESSION)
    live.subscribers["viewer"] = SimpleNamespace(capabilities=frozenset({"session:read", "session:approve"}))
    tokens = set_session_vars(platform="local", session_key=SESSION, session_id=SESSION)
    policy = _ACTIVE_POLICY.set(LocalSessionPolicy(source="gui", platform=SURFACES["gui"], cwd=str(tmp_path), model="m",
                                                   toolsets=(), config_json="{}", request_json="{}", terminal_json="{}"))
    viewer = viewer_turn.set(live)
    try:
        yield answers, prompts
    finally:
        viewer_turn.reset(viewer)
        _ACTIVE_POLICY.reset(policy)
        clear_session_vars(tokens)


def _keys(monkeypatch, **keys):
    monkeypatch.setattr(approval_context, "_get_approval_config", lambda: {"ask_in_local_turns": keys})


@pytest.mark.parametrize("keys", [{}, {"browser_exec": False}, {"execute_code": True}],
                         ids=["missing", "off", "other"])
def test_without_the_key_the_script_runs_unasked(local_viewer, harness, workspace, monkeypatch, keys):
    _keys(monkeypatch, **keys)
    _answers, prompts = local_viewer
    assert _exec()["success"] is True
    assert harness == [CODE] and prompts == []


@pytest.mark.parametrize("answer", ["deny", "once"])
def test_with_the_key_the_viewer_answers_the_card(local_viewer, harness, workspace, monkeypatch, answer):
    _keys(monkeypatch, browser_exec=True)
    answers, prompts = local_viewer
    answers.append(answer)
    _exec()
    assert [p["pattern_key"] for p in prompts] == ["browser_exec"] and CODE in prompts[0]["command"]
    assert harness == ([CODE] if answer == "once" else [])
