"""Vault secret redaction lasts for the whole Hermes process.

A password browser_vault typed into a page stays in that page (and in an SPA's state) after the
conversation moves on, so the next browser read can echo it whatever happened to the session in
between. Each test registers a synthetic secret, drives a real session boundary (``/new``, a
context compression in place and with rotation, ``/resume``), and checks the model-egress boundary
(``redact_sensitive_text``) still scrubs it. Synthetic values only.
"""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from agent.redact import clear_vault_redaction_values, redact_sensitive_text, register_vault_redaction_value

SECRET = "synthetic-vault-pw-7Hq!x2"


@pytest.fixture(autouse=True)
def _registered_secret():
    register_vault_redaction_value(SECRET)
    yield
    clear_vault_redaction_values()


def _still_scrubbed() -> bool:
    out = redact_sensitive_text(f"value={SECRET}")
    return SECRET not in out and "«redacted-vault-secret»" in out


def test_one_time_codes_and_other_fills_never_evict_a_password():
    """The old registry was one 64-entry LRU: 64 OTP codes pushed the password out."""
    for i in range(500):
        register_vault_redaction_value(f"{i:06d}", transient=True)
    for i in range(200):
        register_vault_redaction_value(f"another-saved-password-{i}")
    assert _still_scrubbed()
    assert "000499" not in redact_sensitive_text("code 000499")  # the newest codes are still scrubbed


def _agent(**kwargs):
    with patch.dict(os.environ, {"OPENROUTER_API_KEY": "test-key"}):
        from run_agent import AIAgent
        return AIAgent(api_key="test-key", base_url="https://openrouter.ai/api/v1", model="test/model",
                       quiet_mode=True, skip_context_files=True, skip_memory=True, **kwargs)


def test_survives_new(tmp_path):
    """``/new`` ends the session through the real lifecycle (on_session_finalize, plugin hooks such
    as Camofox's tab cleanup, on_session_reset) and resets the agent's session state."""
    from cli import HermesCLI

    cli = HermesCLI()
    cli.agent = _agent(session_id="before-new")
    cli.conversation_history = [{"role": "user", "content": "log me in"}]
    old = cli.session_id
    cli.new_session(silent=True)
    assert cli.session_id != old
    assert _still_scrubbed()


@pytest.mark.parametrize("in_place", [True, False], ids=["in-place", "rotating"])
def test_survives_context_compression(tmp_path, in_place):
    from tests.fixtures.storage_seed import seed_session
    from tests.gateway.fixtures.storage_handles import storage_handle

    db = storage_handle(tmp_path)
    seed_session(db, "compress-me", "cli")
    agent = _agent(persistence=db, session_id="compress-me")
    compressor = MagicMock()
    compressor.compress.return_value = [{"role": "user", "content": "[CONTEXT COMPACTION] summary"},
                                        {"role": "user", "content": "tail"}]
    compressor.compression_count, compressor.last_prompt_tokens, compressor.last_completion_tokens = 1, 0, 0
    compressor._last_summary_error = compressor._last_aux_model_failure_model = None
    compressor._last_aux_model_failure_error = None
    compressor._last_compress_aborted = False
    agent.context_compressor, agent.compression_in_place = compressor, in_place

    messages = [{"role": "user", "content": f"m{i}"} for i in range(20)]
    agent._compress_context(messages, "sys", approx_tokens=120_000)
    compressor.compress.assert_called()
    assert (agent.session_id == "compress-me") is in_place  # the path under test really ran
    assert _still_scrubbed()


def test_survives_resume(tmp_path):
    """``/resume`` ends the current session and re-binds the agent to another one."""
    from cli import HermesCLI

    cli = HermesCLI.__new__(HermesCLI)
    cli.session_id, cli._resumed, cli._pending_title = "current_session", False, None
    cli.conversation_history, cli._pending_resume_sessions, cli.resume_display = [], None, "minimal"
    cli.agent = _agent(session_id="current_session")
    cli._session_db = MagicMock()
    cli._session_db.get_session.return_value = {"id": "older", "title": "Older"}
    cli._session_db.resolve_resume_session_id.return_value = "older"
    history = [{"role": "user", "content": "hello"}, {"role": "assistant", "content": "hi"}]
    cli._session_db.get_resume_conversations.return_value = (history, history)
    with patch("hermes_cli.main._resolve_session_by_name_or_id", return_value="older"), patch("cli._cprint"):
        cli._handle_resume_command("/resume older")
    assert cli.session_id == "older" and cli.agent.session_id == "older"
    assert _still_scrubbed()


def test_registrations_stay_with_their_profile(tmp_path, monkeypatch):
    """Process lifetime does not widen the scope: profile B never sees profile A's secret."""
    monkeypatch.setenv("HERMES_HOME", str(Path(tmp_path) / "other-profile"))
    assert SECRET in redact_sensitive_text(SECRET)
