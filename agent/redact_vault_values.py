"""Exact-value redaction of secrets that transited a server-side vault fill (browser_vault).

Re-exported by ``agent.redact``; moved out of it unchanged.
"""

from __future__ import annotations

import threading

# ---------------------------------------------------------------------------
# Vault-value redaction registry (profile-scoped, process lifetime)
# ---------------------------------------------------------------------------
# Exact secret values that transited a server-side vault fill (browser_vault). Generic
# credential-shaped regexes cannot catch an arbitrary user password, so the fill path registers
# the exact bytes and every browser_* tool result (including browser_cdp Runtime.evaluate
# passthrough) is scrubbed against them before it can reach the model. Memory only: never
# persisted or logged. Keyed by profile home so a multiplex gateway never scrubs profile B's
# output with profile A's passwords (which would also confirm to B that the bytes exist).
#
# Lifetime is the PROCESS, not the session: a password typed into a page stays in that page (and in
# a site's SPA state) after /new, a context compression or a /resume, and the next browser read on
# that tab would echo it. Nothing in Hermes clears this registry in a running process; session
# boundaries, compression and resume never touch it. A credential (password, card, bearer token) is
# never evicted: their number is bounded by the vault, not by how often they are filled. Only
# ``transient`` values (one-time codes, dead within a minute) share a small bounded bucket, so a
# fill-heavy session cannot grow it forever and can never push a password out.
_VAULT_TRANSIENT_MAX_PER_PROFILE = 64
_VAULT_REDACTION_VALUES: dict = {}  # profile home → {value: None} (credentials, never evicted)
_VAULT_TRANSIENT_VALUES: dict = {}  # profile home → ordered {value: None} (one-time codes, bounded)
_VAULT_REDACTION_LOCK = threading.Lock()


def _vault_scope() -> str:
    from hermes_constants import get_hermes_home
    return str(get_hermes_home())


def register_vault_redaction_value(value, *, transient: bool = False) -> None:
    """Register an exact vault secret value for model-facing redaction, for the rest of the process.

    Called by the vault fill path BEFORE the injection happens, so no later browser tool result
    can echo the value back into model context. Also registers the form a text input normalizes
    it to (CR/LF stripped), since that is what the page holds. ``transient=True`` is for a
    one-time code: kept in a bounded bucket where the oldest codes go first.
    """
    if not isinstance(value, str) or not value:
        return
    normalized = value.replace("\r", "").replace("\n", "")
    with _VAULT_REDACTION_LOCK:
        scope = _vault_scope()
        credentials = _VAULT_REDACTION_VALUES.setdefault(scope, {})
        bucket = _VAULT_TRANSIENT_VALUES.setdefault(scope, {}) if transient else credentials
        for v in (value, normalized):
            if v and v not in credentials:
                bucket.pop(v, None)  # re-registering refreshes recency
                bucket[v] = None
        while transient and len(bucket) > _VAULT_TRANSIENT_MAX_PER_PROFILE:
            del bucket[next(iter(bucket))]


def clear_vault_redaction_values() -> None:
    """Drop the current profile's registered values. Test teardown only: no running Hermes path
    calls this, because a filled page keeps the value after any session boundary."""
    with _VAULT_REDACTION_LOCK:
        _VAULT_REDACTION_VALUES.pop(_vault_scope(), None)
        _VAULT_TRANSIENT_VALUES.pop(_vault_scope(), None)


def redact_registered_vault_values(text: str) -> str:
    """Exact-substring scrub of every vault secret value registered for the current profile."""
    if not isinstance(text, str) or not text:
        return text
    with _VAULT_REDACTION_LOCK:
        scope = _vault_scope()
        registered = [*_VAULT_REDACTION_VALUES.get(scope, ()), *_VAULT_TRANSIENT_VALUES.get(scope, ())]
    values = sorted(registered, key=len, reverse=True)  # longest first: a substring never shadows its superstring
    for value in values:
        if value in text:
            text = text.replace(value, "«redacted-vault-secret»")
    return text
