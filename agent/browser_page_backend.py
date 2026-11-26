"""Browser page backend ABC: a browser that owns its pages outside Hermes's CDP session.

``browser_vault`` inspects and fills the page the agent is driving. For ``browser_exec`` that page sits
behind the task's CDP supervisor. A plugin browser with its own transport (Camofox's REST server) has
no CDP endpoint, so it registers one of these via :meth:`PluginContext.register_browser_page_backend`
and the vault evaluates its inspection, origin-check and fill scripts through it instead.

Core keeps the secret contract: it wraps every secret-bearing script so a page exception never reaches
the backend's error text, replaces any failure on that path with fixed text, and registers the filled
value with the browser-result redaction boundary. The backend only carries the script to its page.

A backend whose server can fill a form itself, in one server-side step, answers ``fill_mode`` with
:attr:`FillMode.ATOMIC`: the vault then inspects the page as usual but hands the values to
:meth:`BrowserPageBackend.atomic_fill` instead of sending a secret-bearing script, so the credential
never travels inside page JavaScript. :attr:`FillMode.REFUSED` turns secret-bearing writes off on that
page altogether (a strict backend whose server has no atomic fill); the vault refuses before it
resolves any secret.
"""

from __future__ import annotations

import abc
import enum
from dataclasses import dataclass, field
from typing import Any, Literal

from agent.provider_base import ProviderBase


class FillMode(enum.Enum):
    """How ``browser_vault`` writes a secret on this backend's page."""

    EVALUATE = "evaluate"  # the vault's own fill script, through ``evaluate(secret=True)``
    ATOMIC = "atomic"  # ``atomic_fill``: the server fills (and for a login submits) in one step
    REFUSED = "refused"  # no secret write on this page; the vault refuses before resolving a value


FieldRole = Literal["identifier", "password", "payment", "address", "otp"]


@dataclass(frozen=True)
class AtomicFillField:
    """One control to fill: ``selector`` addresses the control the vault's inspection stamped (a CSS
    attribute selector; it must also match inside open shadow roots), ``value`` is what to write."""

    selector: str
    value: str = field(repr=False)
    role: FieldRole


@dataclass(frozen=True)
class AtomicFillResult:
    """What an atomic fill may report back: never a value. ``error`` is a short fixed code
    (``origin_mismatch``, ``field_not_found``, ``value_rejected``, ``unsupported``, ...)."""

    ok: bool
    url: str = ""
    error: str = ""


class BrowserPageBackend(ProviderBase):
    """A plugin browser whose live page ``browser_vault`` can evaluate JavaScript on."""

    @abc.abstractmethod
    def has_page(self, task_id: str) -> bool:
        """True when this backend already holds a live page for ``task_id`` (the agent navigated it).

        Cheap and side-effect free: never open a tab or a session to answer. ``False`` lets the vault
        fall back to the CDP session."""

    @abc.abstractmethod
    def evaluate(self, task_id: str, expression: str, *, secret: bool) -> Any:
        """Evaluate ``expression`` on the task's current page and return its value; raise on failure.

        Never open a tab. With ``secret=True`` the expression embeds a credential: send it only over a
        transport that keeps it out of argv and off the network in clear text (loopback or HTTPS), never
        follow a redirect with it, and never log it. Exception text on that path is discarded by core.

        Return the expression's own value: do not resolve it as a promise or thenable. Every vault script
        answers synchronously with a null-prototype object, so a transport that awaits still gets the
        script's verdict, but a non-null-prototype value it awaited would be resolved through the page's
        ``Object.prototype.then``, i.e. answered by the page."""

    def fill_mode(self, task_id: str) -> FillMode:
        """How the vault writes a secret on ``task_id``'s page. Default: its fill script via ``evaluate``."""
        return FillMode.EVALUATE

    def atomic_fill(self, task_id: str, *, origin: str, fields: list[AtomicFillField], submit: bool) -> AtomicFillResult:
        """Fill ``fields`` on the task's page in one server-side step; called only under ``FillMode.ATOMIC``.

        The server must check the page's origin is exactly ``origin`` before writing, write each value,
        verify it, submit when ``submit`` (a login) and treat the tab as credential-tainted from then on.
        Never put a value in a log, an error or the result."""
        raise NotImplementedError(f"{self.name} has no atomic fill")
