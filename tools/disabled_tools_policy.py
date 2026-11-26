"""Per-tool deny list: ``agent.disabled_tools`` in the profile's config.yaml.

``agent.disabled_toolsets`` removes whole toolsets; this removes single tools inside an enabled one
(``browser_console`` and ``browser_vision`` from the Camofox toolset, say). It is read from the
profile's config at every decision, not stored on an agent, so every agent the profile runs (CLI,
gateway, TUI, cron, delegated children in or out of process) carries the same deny list with nothing
to inherit.

Two decisions, same as :mod:`tools.hosted_tool_policy`, at the same sites:

* the tool list: ``model_tools._select_tool_names`` subtracts these names LAST, after
  ``disabled_toolsets``, so no composite toolset adds one back; the Tool Search catalog and bridge
  read the same selection.
* dispatch: :func:`disabled_tool_refusal` answers before any handler, at every execution primitive
  (the agent loop's ``_dispatch_authorized_once``, ``handle_function_call``, ``ToolRegistry.dispatch``,
  the inline-executor table), so a name the model learned elsewhere still does not run.
"""

from __future__ import annotations

from typing import Optional


def disabled_tools() -> frozenset[str]:
    """The tool names ``agent.disabled_tools`` lists for the active profile (empty when unset)."""
    from agent.skill_utils import parse_config_string_list
    from hermes_cli.config import load_config_readonly

    agent_cfg = load_config_readonly().get("agent") or {}
    raw = agent_cfg.get("disabled_tools") if isinstance(agent_cfg, dict) else None
    return frozenset(name.strip() for name in parse_config_string_list(raw or []) if name.strip())


def dispatch_refusal(tool_name: str) -> tuple[Optional[str], str]:
    """``(message, error_type)`` for a call that may not run: the hosted allowlist first, then the
    profile's deny list. ``message`` is ``None`` when the call may run."""
    from tools.hosted_tool_policy import hosted_tool_refusal
    if (hosted := hosted_tool_refusal(tool_name)) is not None:
        return hosted, "hosted_tool_refused"
    return disabled_tool_refusal(tool_name), "disabled_tool"


def disabled_tool_refusal(tool_name: str) -> Optional[str]:
    """Why *tool_name* may not run in this profile, or ``None``."""
    if tool_name not in disabled_tools():
        return None
    return (f"{tool_name} is disabled for this profile (agent.disabled_tools). "
            "Do not retry it; use another tool or tell the user.")
