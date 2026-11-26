"""browser_vault on a page backend that fills atomically (``FillMode.ATOMIC``) or refuses secret writes
(``FillMode.REFUSED``, strict mode without server support).

The vault still inspects the page and checks the exact origin with non-secret scripts, but no script
it sends ever carries the credential: the values go to ``atomic_fill`` as stamped-selector fields, a
login is submitted in that one step, and the result reports counts only. Under REFUSED nothing is
resolved or written. Synthetic secrets only.
"""

import json
from unittest.mock import patch

import pytest

from agent.browser_page_backend import AtomicFillResult, BrowserPageBackend, FillMode
from agent.vault_store import VaultStore

SECRET = "atomic-synthetic-pw-41"
CONTROLS = [
    {"autocomplete": "email", "formIndex": 0, "index": 0, "label": "", "name": "email", "type": "email"},
    {"autocomplete": "current-password", "formIndex": 0, "index": 1, "label": "", "name": "pw", "type": "password"},
]


class AtomicPage(BrowserPageBackend):
    name = "atomicpage"

    def __init__(self, mode):
        self.mode, self.url, self.evals, self.fills = mode, "https://example.com/login", [], []
        self.answer = AtomicFillResult(ok=True, url="https://example.com/home")

    def has_page(self, task_id):
        return True

    def fill_mode(self, task_id):
        return self.mode

    def evaluate(self, task_id, expression, *, secret):
        self.evals.append((expression, secret))
        if "location.href" in expression:
            return self.url
        return json.dumps(CONTROLS)

    def atomic_fill(self, task_id, *, origin, fields, submit):
        self.fills.append({"origin": origin, "fields": fields, "submit": submit})
        return self.answer


@pytest.fixture()
def vault(tmp_path, monkeypatch):
    from agent import browser_page_registry
    from tools import browser_vault_tool

    def cdp_used(*args, **kwargs):
        raise AssertionError("CDP supervisor used while a page backend holds the task's page")

    monkeypatch.setattr(browser_vault_tool, "_ensure_supervisor", cdp_used)
    store = VaultStore(base_dir=tmp_path / "vault")
    meta = store.add_item(kind="login", label="Example", origin="https://example.com",
                          secret={"identifier_type": "email", "identifier": "a@example.com", "password": SECRET})
    resolved = []
    real_resolve = store.resolve_secret

    def counting_resolve(item_id):
        resolved.append(item_id)
        return real_resolve(item_id)

    monkeypatch.setattr(store, "resolve_secret", counting_resolve)

    def install(mode):
        page = AtomicPage(mode)
        browser_page_registry.register_provider(page)
        return page

    with patch("agent.vault_store.get_vault_store", return_value=store):
        yield install, meta, resolved
    browser_page_registry._reset_for_tests()


def test_an_atomic_login_never_sends_the_password_in_a_script(vault):
    from tools import browser_vault_tool

    install, meta, resolved = vault
    page = install(FillMode.ATOMIC)
    raw = browser_vault_tool.browser_vault_fill(meta.id)
    out = json.loads(raw)
    assert resolved == [meta.id]  # the counter is live, so the refusal tests' "nothing resolved" means something
    assert out["success"] is True and out["submitted"] is True and out["filled_fields"] == 2, out
    assert out["identifier_filled"] is True and "credential-tainted" in out["next"]
    assert SECRET not in raw
    assert not any(secret or SECRET in expr for expr, secret in page.evals)  # no secret-bearing script at all
    [call] = page.fills
    assert call["origin"] == "https://example.com" and call["submit"] is True
    by_role = {f.role: f for f in call["fields"]}
    assert by_role["password"].value == SECRET and by_role["identifier"].value == "a@example.com"
    # Each field addresses the control this inspection stamped, never a position or a guess.
    assert all(f.selector.startswith('[data-hermes-vault-slot-') for f in call["fields"])
    assert SECRET not in repr(call["fields"])  # a logged field never shows its value


def test_the_origin_is_checked_before_the_atomic_step(vault):
    from tools import browser_vault_tool

    install, meta, resolved = vault
    page = install(FillMode.ATOMIC)
    page.url = "https://evil.example/login"
    out = json.loads(browser_vault_tool.browser_vault_fill(meta.id))
    assert out["error_type"] == "origin_mismatch" and page.fills == [] and resolved == []


@pytest.mark.parametrize("error, error_type", [("origin_mismatch", "origin_changed"),
                                               ("field_not_found", "atomic_fill_failed"),
                                               (f"bad {SECRET}", "atomic_fill_failed")])
def test_a_server_side_failure_reports_a_fixed_code_only(vault, error, error_type):
    from tools import browser_vault_tool

    install, meta, _ = vault
    page = install(FillMode.ATOMIC)
    page.answer = AtomicFillResult(ok=False, error=error)
    raw = browser_vault_tool.browser_vault_fill(meta.id)
    out = json.loads(raw)
    assert out["success"] is False and out["error_type"] == error_type and SECRET not in raw


def test_strict_mode_without_server_support_refuses_before_resolving(vault):
    """REFUSED never falls back to the scripted write: nothing is resolved, sent or filled."""
    from tools import browser_vault_tool

    install, meta, resolved = vault
    page = install(FillMode.REFUSED)
    out = json.loads(browser_vault_tool.browser_vault_fill(meta.id))
    assert out["error_type"] == "strict_fill_unavailable"
    assert resolved == [] and page.fills == []
    assert not any(secret for _expr, secret in page.evals)


def test_a_backend_that_cannot_say_its_mode_is_treated_as_refusing(vault):
    from tools import browser_vault_tool

    install, meta, resolved = vault
    page = install(FillMode.ATOMIC)
    page.fill_mode = lambda task_id: (_ for _ in ()).throw(RuntimeError("probe failed"))
    out = json.loads(browser_vault_tool.browser_vault_fill(meta.id))
    assert out["error_type"] == "strict_fill_unavailable" and resolved == []


def test_a_user_typed_code_goes_through_the_atomic_step_too(vault, monkeypatch):
    from agent.vault_backends import unlock
    from tools import browser_vault_tool

    install, _meta, _ = vault
    page = install(FillMode.ATOMIC)
    otp = [{"autocomplete": "one-time-code", "formIndex": 0, "index": 0, "label": "code", "name": "otp",
            "type": "text"}]
    page.evaluate = lambda task_id, expr, *, secret: (page.evals.append((expr, secret)) or
                                                      (page.url if "location.href" in expr else json.dumps(otp)))
    monkeypatch.setattr(unlock, "get_code_prompt_callback", lambda: (lambda site, hint: "135 790"))
    monkeypatch.setattr(unlock, "can_prompt_here", lambda prompt: True)
    raw = browser_vault_tool.browser_vault_enter_code()
    out = json.loads(raw)
    assert out["success"] is True and out["filled_fields"] == 1, out
    [call] = page.fills
    assert [f.value for f in call["fields"]] == ["135790"] and call["fields"][0].role == "otp"
    assert call["submit"] is False and not any(secret for _e, secret in page.evals)
