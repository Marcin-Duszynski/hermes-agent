"""Atomic and strict credential writes on a plugin page backend (``agent.browser_page_backend.FillMode``).

``browser_vault`` normally writes a secret with its own fill script (``evaluate(secret=True)``). A page
backend may instead fill on its server in one step (``FillMode.ATOMIC``: the value never travels inside
page JavaScript, and the server submits a login and taints the tab itself), or turn secret writes off
(``FillMode.REFUSED``: a strict backend whose server cannot fill atomically). The vault asks once per
operation, before it resolves any secret, and on the channel the operation pinned.

Inspection, classification, the exact-origin pre-check, payment confirmation, the Bot Desktop takeover
check and redaction stay the vault's; only the write moves to the server. The result reports counts
and a fixed error code, never a value.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Optional

from agent.browser_page_backend import AtomicFillField, AtomicFillResult, FillMode
from agent.vault_login_classifier import INSPECTION_STAMP_ATTR

logger = logging.getLogger(__name__)

STRICT_REFUSAL = {
    "success": False, "error_type": "strict_fill_unavailable",
    "error": ("This browser fills credentials only in one server-side step (strict vault mode), and its server "
              "does not offer that step. Nothing was filled. Do not retry: tell the user the browser server "
              "needs the vault-login endpoint, or ask them to log in themselves."),
}

_ROLE_BY_KIND = {"payment": "payment", "address": "address"}
_ERROR_CODE = re.compile(r"[a-z][a-z0-9_]{0,39}")


def page_fill_mode(page: Any, task_id: str) -> FillMode:
    """How a secret may be written on ``page`` (``None`` = the CDP session: always its script). A
    backend that fails to answer, or answers nonsense, is treated as refusing: never a script on doubt."""
    probe = getattr(page, "fill_mode", None)
    if probe is None:  # the CDP session, or a page object predating the seam: the vault's own script
        return FillMode.EVALUATE
    try:
        mode = probe(task_id)
    except Exception as exc:  # health: allow BLE001 -- a plugin failure fails closed
        logger.debug("browser page backend %s.fill_mode raised %s", getattr(page, "name", "?"), type(exc).__name__)
        return FillMode.REFUSED
    return mode if isinstance(mode, FillMode) else FillMode.REFUSED


def _role(fill: dict[str, Any], kind: str) -> str:
    if kind in _ROLE_BY_KIND:
        return _ROLE_BY_KIND[kind]
    token = fill.get("token")
    return {"current-password": "password", "one-time-code": "otp"}.get(token, "identifier")


def _fields(fills: list[dict[str, Any]], nonce: str, kind: str) -> list[AtomicFillField]:
    attr = f"{INSPECTION_STAMP_ATTR}-{nonce}"
    return [AtomicFillField(selector=f'[{attr}="{int(f["index"])}"]', value=str(f["value"]), role=_role(f, kind))
            for f in fills]


def atomic_write(page: Any, task_id: str, fills: list[dict[str, Any]], nonce: str, origin: str, *,
                 kind: str, submit: bool) -> dict[str, Any]:
    """Hand ``fills`` (stamped by the inspection ``nonce``) to ``page.atomic_fill``. Returns
    ``{"success": True, "filled": n, "url": ...}`` or a refusal whose text names only a fixed code."""
    from agent.redact import redact_sensitive_text

    try:
        result = page.atomic_fill(task_id, origin=origin, fields=_fields(fills, nonce, kind), submit=submit)
    except Exception as exc:  # health: allow BLE001 -- its text may quote a value; only the type is logged
        logger.debug("atomic vault fill on %s raised %s", getattr(page, "name", "?"), type(exc).__name__)
        result = AtomicFillResult(ok=False, error="backend_failed")
    if not isinstance(result, AtomicFillResult):
        result = AtomicFillResult(ok=False, error="backend_failed")
    if not result.ok:
        code = result.error if _ERROR_CODE.fullmatch(result.error or "") else "failed"
        if code == "origin_mismatch":
            return {"success": False, "error_type": "origin_changed",
                    "error": "The page navigated before the fill. Nothing was written."}
        return {"success": False, "error_type": "atomic_fill_failed",
                "error": f"The {getattr(page, 'name', 'browser')} browser did not complete the fill ({code})."}
    return {"success": True, "filled": len(fills), "url": redact_sensitive_text(str(result.url or ""))}


def login_next(submitted_url: Optional[str]) -> str:
    """The next step after an atomic login fill, which the server already submitted."""
    where = f" (now on {submitted_url})" if submitted_url else ""
    return ("The form was filled and submitted in one step" + where + ". Take a browser_snapshot to see the "
            "result. This tab is now credential-tainted: page scripts, screenshots and vision stay refused on "
            "it until it is closed.")
