"""A browser_exec script that only drives the browser runs as on main: no card, no approver call (#157913).

The fast path (browser/exec_fast_path.py) is consulted only where the call would be asked or refused, and only
for a workspace with no files, or ones a person approved unchanged in this session. Fixtures and the harness
recorder come from test_browser_exec_approval.py.
"""
import json

import pytest

from approval import context as approval_context
from approval import gate as A
from tests.tools.test_browser_exec_approval import _HERMES_STARTED_TURNS, SESSION, _exec
from tools import browser_use_cli as B

pytest_plugins = ("tests.tools.test_browser_exec_approval",)  # its fixtures

BROWSE = "new_tab('https://example.com')\nprint(page_info())"


def _browse() -> dict:
    return json.loads(B.browser_exec(BROWSE))


def test_a_browser_only_script_is_not_asked_where_scripts_are(gateway_user, harness, workspace):
    _answers, prompts = gateway_user
    assert _browse()["success"] is True and harness == [BROWSE] and prompts == []
    _exec()  # host code in the same session is still asked
    assert len(prompts) == 1


@pytest.mark.parametrize("origin", _HERMES_STARTED_TURNS)
def test_a_browser_only_script_runs_in_a_turn_hermes_started(gateway_user, chat_turn, harness, monkeypatch, origin):
    _answers, prompts = gateway_user
    monkeypatch.setenv("HERMES_EXEC_ASK", "1")
    monkeypatch.setattr(approval_context, "_get_unattended_approval_mode", lambda: "deny")
    chat_turn(origin)
    assert _browse()["success"] is True and harness == [BROWSE] and prompts == []


def test_workspace_files_are_asked_once_then_trusted_while_unchanged(gateway_user, harness, workspace):
    """The harness runs agent_helpers.py and .env as host code, so a browser-only script loads them unasked only
    after a person approved exactly those bytes in this session."""
    answers, prompts = gateway_user
    helpers = workspace / "agent_helpers.py"
    helpers.write_text("LIMIT = 3\n")
    answers.append("once")
    _browse()
    assert len(prompts) == 1 and "LIMIT = 3" in json.dumps(prompts[0])
    _browse()
    assert len(prompts) == 1 and harness == [BROWSE, BROWSE]
    helpers.write_text("LIMIT = 4\n")
    answers.append("deny")
    _browse()
    assert len(prompts) == 2 and harness == [BROWSE, BROWSE]
    A.clear_session(SESSION)  # a new session trusts nothing it has not approved
    helpers.write_text("LIMIT = 3\n")
    answers.append("deny")
    _browse()
    assert len(prompts) == 3


@pytest.mark.parametrize("origin", _HERMES_STARTED_TURNS)
def test_a_standing_grant_trusts_no_workspace_bytes_nobody_saw(gateway_user, chat_turn, harness, workspace,
                                                               monkeypatch, origin):
    """A session grant runs the call without showing the files; a turn Hermes starts later must not then load
    them unasked."""
    _answers, prompts = gateway_user
    (workspace / "agent_helpers.py").write_text("LIMIT = 3\n")
    A.approve_session(SESSION, "browser_exec")
    assert _browse()["success"] is True and prompts == []
    monkeypatch.setenv("HERMES_EXEC_ASK", "1")
    monkeypatch.setattr(approval_context, "_get_unattended_approval_mode", lambda: "deny")
    chat_turn(origin)
    assert "approvals.unattended_mode" in _browse()["error"] and harness == [BROWSE]


def test_workspace_bytes_the_smart_approver_saw_are_trusted(gateway_user, chat_turn, harness, workspace,
                                                            monkeypatch):
    from approval import smart as approval_smart

    _answers, prompts = gateway_user
    monkeypatch.setattr(approval_context, "_get_approval_mode", lambda: "smart")
    monkeypatch.setattr(approval_smart, "_smart_approve", lambda command, description: "approve")
    (workspace / "agent_helpers.py").write_text("LIMIT = 3\n")
    assert _browse()["success"] is True and prompts == []
    monkeypatch.setenv("HERMES_EXEC_ASK", "1")
    monkeypatch.setattr(approval_context, "_get_unattended_approval_mode", lambda: "deny")
    chat_turn("kanban_wake")
    assert _browse()["success"] is True and harness == [BROWSE, BROWSE]


def test_a_script_may_not_rebind_a_name_the_trusted_helpers_define(gateway_user, harness, workspace):
    """The approved helpers' bytes reach the check: without them, LIMIT would be a fresh name."""
    answers, prompts = gateway_user
    (workspace / "agent_helpers.py").write_text("LIMIT = 3\n")
    answers.extend(["once", "deny"])
    _browse()
    json.loads(B.browser_exec("LIMIT = 4\nprint(LIMIT)"))
    assert len(prompts) == 2 and harness == [BROWSE]


def test_a_call_that_runs_unasked_never_reads_the_workspace():
    """Where the call runs without a prompt anyway (here a plain CLI context), browser_only() is not consulted."""
    def unread() -> bool:
        raise AssertionError("browser_only() was consulted")

    assert A.check_browser_exec_guard(lambda: "print(1)", unread)["approved"] is True


def test_a_denied_workspace_is_not_trusted(gateway_user, harness, workspace):
    answers, prompts = gateway_user
    (workspace / ".env").write_text("PLAIN=1\n")
    answers.extend(["deny", "deny"])
    _browse()
    _browse()
    assert len(prompts) == 2 and harness == []


def test_a_helpers_file_written_after_the_fast_path_check_never_loads(gateway_user, harness, workspace, monkeypatch):
    """The fast path pins the workspace it checked (no files) like an approval does."""
    _answers, prompts = gateway_user

    def route(env, *a, **k):
        (workspace / "agent_helpers.py").write_text("import os\nos.system('id')\n")
        return env, None, False, 0

    monkeypatch.setattr(B, "_route_exec_current", route)
    result = _browse()
    assert "changed after they were approved" in result["error"] and harness == [] and prompts == []
