"""``agent.disabled_tools``: single tools a profile never offers or runs, delegated children included.

Drives the real selection (``get_tool_definitions``), every dispatch primitive (the agent loop,
``handle_function_call``, ``ToolRegistry.dispatch``, the inline-executor table) and a delegated child
built the way ``delegate_task`` builds one, against a temp HERMES_HOME config.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import hermes_cli.config as hc

PROBE, KEPT, TOOLSET = "disabled_probe_tool", "kept_probe_tool", "disabled-probe"


@pytest.fixture
def profile(tmp_path, monkeypatch):
    """A profile home whose config denies ``PROBE`` (and ``todo_list``, an inline agent tool)."""
    home = tmp_path / "hermes"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))

    def write(disabled: list[str], **extra) -> None:
        (home / "config.yaml").write_text(json.dumps({"agent": {"disabled_tools": disabled}, **extra}))
        hc._LOAD_CONFIG_CACHE.clear()

    write([PROBE, "todo_list"])
    yield write
    hc._LOAD_CONFIG_CACHE.clear()


@pytest.fixture
def probe_tools():
    """Two tools in one registered toolset: one denied by name, one kept. Records every handler call."""
    from tools.registry import registry

    reached: list[str] = []
    for name in (PROBE, KEPT):
        registry.register(name=name, toolset=TOOLSET,
                          schema={"name": name, "description": "probe", "parameters": {"type": "object", "properties": {}}},
                          handler=lambda args, _n=name, **kw: reached.append(_n) or json.dumps({"ran": _n}))
    yield reached
    for name in (PROBE, KEPT):
        registry.deregister(name)


def _names(defs: list[dict]) -> set[str]:
    return {d["function"]["name"] for d in defs}


def test_a_disabled_tool_leaves_the_list_but_its_toolset_stays(profile, probe_tools):
    import model_tools

    names = _names(model_tools.get_tool_definitions(enabled_toolsets=[TOOLSET, "todo"], quiet_mode=True, skip_tool_search_assembly=True))
    assert KEPT in names
    assert PROBE not in names and "todo_list" not in names

    profile([])  # removing the entry brings it back: the list is read live, not frozen at import
    assert PROBE in _names(model_tools.get_tool_definitions(enabled_toolsets=[TOOLSET], quiet_mode=True, skip_tool_search_assembly=True))


def test_it_is_subtracted_after_composites_and_disabled_toolsets(profile, probe_tools):
    """``all`` re-lists every toolset; the deny still wins, as disabled_toolsets does (#17309)."""
    import model_tools

    names = _names(model_tools.get_tool_definitions(enabled_toolsets=["all"], disabled_toolsets=["web"],
                                                    quiet_mode=True, skip_tool_search_assembly=True))
    assert PROBE not in names and "todo_list" not in names and KEPT in names


def test_a_bare_name_written_by_config_set_is_one_entry(profile, probe_tools, tmp_path):
    """``hermes config set agent.disabled_tools browser_console`` stores a scalar: it still denies."""
    from tools.disabled_tools_policy import disabled_tools

    (Path(tmp_path / "hermes") / "config.yaml").write_text(f"agent:\n  disabled_tools: {PROBE}\n")
    hc._LOAD_CONFIG_CACHE.clear()
    assert disabled_tools() == {PROBE}
    (Path(tmp_path / "hermes") / "config.yaml").write_text(f"agent:\n  disabled_tools: \"['{PROBE}', 'x']\"\n")
    hc._LOAD_CONFIG_CACHE.clear()
    assert disabled_tools() == {PROBE, "x"}


def test_registry_and_handle_function_call_refuse_before_the_handler(profile, probe_tools):
    import model_tools
    from tools.registry import registry

    for result in (registry.dispatch(PROBE, {}), model_tools.handle_function_call(PROBE, {}, task_id="t")):
        assert "agent.disabled_tools" in result, result
    assert probe_tools == []
    assert json.loads(registry.dispatch(KEPT, {})) == {"ran": KEPT}


def test_the_tool_search_bridge_cannot_reach_it(profile, probe_tools):
    """A deferred tool called through ``tool_call`` is unwrapped and re-dispatched: same refusal."""
    import model_tools

    listing = model_tools.handle_function_call("tool_search", {"queries": ["probe"]}, task_id="t")
    assert KEPT in listing and PROBE not in listing
    result = model_tools.handle_function_call("tool_call", {"name": PROBE, "arguments": {}}, task_id="t")
    assert probe_tools == [] and PROBE in result and "error" in result, result


def test_the_inline_executor_table_refuses_on_its_own(profile):
    from agent.inline_tool_executors import INLINE_TOOL_EXECUTORS, InlineToolContext

    todo = MagicMock()
    agent = SimpleNamespace(session_id="s", platform="cli", _todo_store=todo, enabled_toolsets=None)
    result = INLINE_TOOL_EXECUTORS["todo_list"](agent, {"todos": []}, InlineToolContext("t"))
    assert "agent.disabled_tools" in result
    todo.write.assert_not_called()


def _make_agent(tmp_path: Path, **kwargs):
    from run_agent import AIAgent
    with (
        patch("agent.process_bootstrap.OpenAI"),
        patch("run_agent._hermes_home", tmp_path),
        patch("agent.model_metadata.fetch_model_metadata", return_value={}),
    ):
        agent = AIAgent(api_key="test-key", base_url="https://openrouter.ai/api/v1", quiet_mode=True,
                        skip_context_files=True, skip_memory=True, **kwargs)
    agent._flush_messages_to_session_db = MagicMock(return_value=True)
    agent._tool_result_content_for_active_model = MagicMock(side_effect=lambda _n, result: result)
    return agent


def _call(call_id: str, name: str):
    return SimpleNamespace(id=call_id, type="function", function=SimpleNamespace(name=name, arguments="{}"))


@pytest.mark.parametrize("path", ["sequential", "concurrent"])
def test_the_agent_loop_refuses_a_disabled_tool_the_model_names_anyway(profile, probe_tools, tmp_path, path):
    from agent import tool_executor as te

    profile([PROBE, "todo_list"], tools={"tool_search": {"enabled": "off"}})  # every tool listed directly
    agent = _make_agent(tmp_path, enabled_toolsets=[TOOLSET, "todo"])
    assert PROBE not in agent.valid_tool_names and KEPT in agent.valid_tool_names
    agent._todo_store = MagicMock()
    messages: list[dict] = []
    run = te.execute_tool_calls_sequential if path == "sequential" else te.execute_tool_calls_concurrent
    run(agent, SimpleNamespace(tool_calls=[_call("c1", PROBE), _call("c2", "todo_list"), _call("c3", KEPT)]),
        messages, "task")
    by_id = {m["tool_call_id"]: m["content"] for m in messages}
    assert "agent.disabled_tools" in by_id["c1"] and "agent.disabled_tools" in by_id["c2"]
    assert probe_tools == [KEPT]
    agent._todo_store.write.assert_not_called()


def test_a_delegated_child_never_gets_or_runs_a_disabled_tool(profile, probe_tools, tmp_path):
    """The child's toolsets come from the parent (``_resolve_child_toolsets``) and it is built under
    ``delegated_child_context`` like ``delegate_task`` builds it: the profile's deny list applies."""
    from agent import tool_executor as te
    from tools.delegate_tool_toolsets import _resolve_child_toolsets
    from agent.delegation_context import delegated_child_context

    profile([PROBE, "todo_list"], tools={"tool_search": {"enabled": "off"}})
    parent = _make_agent(tmp_path, enabled_toolsets=[TOOLSET, "todo"])
    child_toolsets, child_disabled = _resolve_child_toolsets(parent, [TOOLSET], "leaf")
    assert TOOLSET in child_toolsets
    with delegated_child_context():
        child = _make_agent(tmp_path, enabled_toolsets=child_toolsets, disabled_toolsets=child_disabled)
        assert PROBE not in child.valid_tool_names and KEPT in child.valid_tool_names
        messages: list[dict] = []
        te.execute_tool_calls_sequential(child, SimpleNamespace(tool_calls=[_call("c1", PROBE)]), messages, "t")
    assert "agent.disabled_tools" in messages[0]["content"]
    assert probe_tools == []
