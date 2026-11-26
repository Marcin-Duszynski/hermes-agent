#!/usr/bin/env python3
"""Verify the login browser end to end WITHOUT sudo: a throwaway camofox-login service on a spare
loopback port, driven by this checkout's Hermes CLI (scripted fake model, real tools, real state DB).

    python deploy/camofox-login/verify_local.py --build BUILD_DIR [--port 9391] [--systemd-user]

BUILD_DIR is a third_party/camofox-login-service/build.sh output. Run it with a Python that can import
this checkout (its test environment). Everything lives in a fresh temp dir that is deleted at the end;
the service runs as the calling user with a random key; the vault login is synthetic (a fake user and
a random password on https://the-internet.herokuapp.com/login). Proves:

  * browser_vault fills and submits through POST /tabs/:id/vault-login (strict mode: no page script
    carries the password);
  * on the filled (tainted) tab the service refuses /evaluate and /screenshot and masks snapshots;
  * an item bound to another origin is refused before anything is resolved, and the service itself
    refuses an origin mismatch;
  * the password appears nowhere the model, the state DB or a log could hold it: every request the
    model received, the CLI's output, every file under HERMES_HOME, and the service log.

--systemd-user runs the service under `systemd-run --user` with the unit's unprivileged hardening
(NoNewPrivileges, RestrictAddressFamilies, LockPersonality, ...), to show Camoufox works under it.
Exit status 0 only when every check passed; a JSON summary is printed either way.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

SITE = "https://the-internet.herokuapp.com"
LOGIN_URL = f"{SITE}/login"
USER_ID = "vault-e2e"
SYSTEMD_HARDENING = ("NoNewPrivileges=yes", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
                     "LockPersonality=yes", "RestrictRealtime=yes", "RestrictSUIDSGID=yes",
                     "SystemCallArchitectures=native", "UMask=0077")


class Check:
    def __init__(self):
        self.results: list[dict] = []

    def __call__(self, name: str, ok: bool, detail: str = "") -> bool:
        self.results.append({"check": name, "ok": bool(ok), **({"detail": detail} if detail else {})})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""), flush=True)
        return ok

    @property
    def passed(self) -> bool:
        return bool(self.results) and all(r["ok"] for r in self.results)


def api(port: int, key: str, method: str, path: str, body: dict | None = None) -> tuple[int, object]:
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw, status, ctype = resp.read(), resp.status, resp.headers.get("Content-Type", "")
    except urllib.error.HTTPError as exc:
        raw, status, ctype = exc.read(), exc.code, exc.headers.get("Content-Type", "")
    return status, (json.loads(raw) if "json" in ctype else raw)


def start_service(build: Path, port: int, work: Path, key: str, use_systemd: bool) -> tuple[object, Path]:
    state = work / "service-state"
    state.mkdir(mode=0o700)
    (state / "access-key").write_text(key)
    os.chmod(state / "access-key", 0o600)
    log = work / "service.log"
    env = {
        "PATH": f"{Path(shutil.which('node')).parent}:/usr/bin:/bin", "HOME": str(state), "NODE_ENV": "production",
        "CAMOFOX_PORT": str(port), "CAMOFOX_BIND_HOST": "127.0.0.1",
        "CAMOUFOX_INSTALL_DIR": str(build / "camoufox"), "XDG_CACHE_HOME": str(state / "cache"),
        "CAMOFOX_PROFILE_DIR": str(state / "profiles"), "CAMOFOX_COOKIES_DIR": str(state / "cookies"),
        "CAMOFOX_UPLOADS_DIR": str(state / "uploads"), "CAMOFOX_TRACES_DIR": str(state / "traces"),
        "CAMOFOX_CRASH_REPORT_ENABLED": "false", "CAMOFOX_DISABLE_DEFAULT_ADDONS": "true",
        "STATE_DIRECTORY": str(state), "TMPDIR": str(work),
    }
    # Same as the unit's start wrapper: the key goes from the 0600 file into the environment, never argv.
    wrapper = work / "start.sh"
    wrapper.write_text(f'#!/bin/sh\nset -eu\nCAMOFOX_ACCESS_KEY="$(cat "$STATE_DIRECTORY/access-key")"\n'
                       f'export CAMOFOX_ACCESS_KEY\ncd "{build / "app"}"\nexec node server.js\n')
    wrapper.chmod(0o700)
    if use_systemd:
        unit = f"camofox-login-verify-{port}"
        cmd = ["systemd-run", "--user", "--quiet", "--collect", f"--unit={unit}",
               f"--property=StandardOutput=file:{log}", f"--property=StandardError=file:{log}",
               *[f"--property={p}" for p in SYSTEMD_HARDENING], *[f"--setenv={k}={v}" for k, v in env.items()],
               str(wrapper)]
        subprocess.run(cmd, check=True, timeout=60)
        handle = unit
    else:
        out = open(log, "wb")
        handle = subprocess.Popen([str(wrapper)], env=env, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
    for _ in range(120):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                if "vault-login" in json.loads(resp.read()).get("capabilities", []):
                    return handle, log
        except (urllib.error.URLError, ConnectionError, json.JSONDecodeError):
            pass
        time.sleep(0.5)
    raise RuntimeError(f"service on {port} did not come up:\n{log.read_text(errors='replace')[-3000:]}")


def stop_service(handle) -> None:
    if isinstance(handle, str):
        subprocess.run(["systemctl", "--user", "stop", handle], check=False, timeout=60)
        return
    try:
        os.killpg(handle.pid, signal.SIGTERM)
        handle.wait(timeout=30)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        os.killpg(handle.pid, signal.SIGKILL)


def write_hermes_home(home: Path, base_url: str, port: int, key: str) -> None:
    """The vault-login example profile, the patched Camofox plugin and a fake-model provider."""
    import hermes_yaml as yaml
    from tests.fakes.fake_llm_provider import write_hermes_home as fake_home

    fake_home(home, base_url)
    config = yaml.safe_load((home / "config.yaml").read_text())
    profile = yaml.safe_load((ROOT / "third_party/camofox-plugin/docs/vault-login-profile.yaml").read_text())
    for section, values in profile.items():
        if isinstance(values, dict) and isinstance(config.get(section), dict):
            config[section] = {**config[section], **values}
        else:
            config[section] = values
    # Bitwarden is never touched: the synthetic login lives in the local Hermes vault.
    config["vault"] = {"bitwarden": {"enabled": False}, "onepassword": {"enabled": False}}
    (home / "config.yaml").write_text(yaml.safe_dump(config))
    with open(home / ".env", "a", encoding="utf-8") as env:
        env.write(f"CAMOFOX_URL=http://127.0.0.1:{port}\nCAMOFOX_API_KEY={key}\nCAMOFOX_USER_ID={USER_ID}\n")
    plugins = home / "plugins"
    shutil.copytree(ROOT / "third_party/camofox-plugin", plugins / "camofox",
                    ignore=shutil.ignore_patterns("tests", "__pycache__"))
    # Stands in for `hermes plugins install` from the catalog at the official pin: browser page
    # backends are only admitted from such an install (hermes_cli/plugins_cmd_catalog.py).
    catalog = json.loads((plugins / "camofox/.hermes-catalog.json").read_text())
    (plugins / ".install-metadata.json").write_text(json.dumps({"camofox": {
        "catalog": {"name": "camofox", "pin": catalog["sha"], "repo": catalog["repo"], "sha": catalog["sha"],
                    "tier": catalog["tier"]},
        "pinned": True, "revision": catalog["sha"], "source": f"{catalog['repo']}#camofox"}}))


_ADD_ITEMS = """\
import json, sys
from agent.vault_store import get_vault_store
site, password = sys.stdin.read().split("\\n", 1)
s = get_vault_store()
real = s.add_item(kind="login", label="the-internet", origin=site,
                  secret={"identifier_type": "username", "identifier": "synthetic-user", "password": password})
decoy = s.add_item(kind="login", label="decoy", origin="https://example.com",
                   secret={"identifier_type": "username", "identifier": "decoy-user", "password": "decoy-x"})
print(json.dumps({"real": real.id, "decoy": decoy.id}))
"""


def add_vault_items(home: Path, env: dict, password: str) -> dict:
    """Seed the local vault; the password goes over stdin, never onto a command line."""
    out = subprocess.run([sys.executable, "-c", _ADD_ITEMS], env=env, cwd=ROOT, check=True, capture_output=True,
                         text=True, input=f"{SITE}\n{password}", timeout=120)
    return json.loads(out.stdout.strip().splitlines()[-1])


def tool_results(requests: list[dict]) -> list[str]:
    last = requests[-1]["messages"] if requests else []
    return [m.get("content") if isinstance(m.get("content"), str) else json.dumps(m.get("content"))
            for m in last if m.get("role") == "tool"]


def processes_for_home(home: Path) -> list[int]:
    """PIDs of this user's processes whose HERMES_HOME is *home* (the CLI's detached local gateway)."""
    pids = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            environ = (entry / "environ").read_bytes().split(b"\0")
        except OSError:
            continue
        if f"HERMES_HOME={home}".encode() in environ:
            pids.append(int(entry.name))
    return pids


def stop_hermes(home: Path, env: dict, work: Path) -> bool:
    """Stop the gateway `hermes chat` started for *home*; True when no process of that home is left."""
    subprocess.run([sys.executable, "-m", "hermes_cli.main", "gateway", "stop"], env=env, cwd=work,
                   capture_output=True, timeout=120, check=False)
    for _ in range(20):
        if not processes_for_home(home):
            return True
        time.sleep(0.5)
    for pid in processes_for_home(home):
        os.kill(pid, signal.SIGTERM)
    time.sleep(2)
    return not processes_for_home(home)


def result_json(content: str) -> dict:
    """The JSON object inside a tool result (Hermes wraps tool output in an <untrusted_tool_result> block)."""
    start, end = content.find("{"), content.rfind("}")
    try:
        value = json.loads(content[start:end + 1]) if start >= 0 else {}
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


def scan(needles: dict[str, str], blobs: dict[str, bytes]) -> list[str]:
    return [f"{label} in {where}" for where, blob in blobs.items() for label, needle in needles.items()
            if needle.encode() in blob]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--build", required=True, type=Path)
    parser.add_argument("--port", type=int, default=9391)
    parser.add_argument("--systemd-user", action="store_true")
    parser.add_argument("--keep", action="store_true", help="keep the temp dir (for debugging)")
    args = parser.parse_args()
    if args.port in (9380, 9390):
        parser.error("9380 is the CUA tunnel and 9390 the real service: pick a spare port")

    from tests.fakes.fake_llm_provider import FakeLLMServer, Text, ToolCall

    check = Check()
    work = Path(tempfile.mkdtemp(prefix="camofox-login-verify-"))
    key, password = secrets.token_urlsafe(24), "pw-" + secrets.token_urlsafe(18)
    home, fake_os_home = work / "hermes-home", work / "home"
    fake_os_home.mkdir()
    service = None
    try:
        service, service_log = start_service(args.build.resolve(), args.port, work, key, args.systemd_user)
        check("service up on loopback and advertises vault-login", True)
        status, _ = api(args.port, "wrong-key", "GET", f"/tabs?userId={USER_ID}")
        check("the service refuses a request without its key", status == 401, f"status {status}")

        env = {**{k: v for k, v in os.environ.items() if not k.startswith(("HERMES_", "CAMOFOX_", "OPENAI_"))},
               "HERMES_HOME": str(home), "HOME": str(fake_os_home), "TMPDIR": str(work), "NO_COLOR": "1",
               "PYTHONPATH": str(ROOT)}
        with FakeLLMServer() as model:
            write_hermes_home(home, model.base_url, args.port, key)
            items = add_vault_items(home, env, password)
            model.push(
                ToolCall("browser_navigate", {"url": LOGIN_URL}),
                ToolCall("tool_call", {"name": "browser_vault", "arguments": {"action": "fill", "handle": items["decoy"]}}),
                ToolCall("tool_call", {"name": "browser_vault", "arguments": {"action": "fill", "handle": items["real"]}}),
                ToolCall("browser_snapshot", {}),
                ToolCall("browser_console", {"expression": "document.querySelector('#password').value"}),
                Text("Logged in."),
            )
            cli = subprocess.run([sys.executable, "-m", "hermes_cli.main", "chat", "-q", "Log me in to the-internet.",
                                  "-Q"], env=env, cwd=work, capture_output=True, timeout=600, check=False)
            requests = model.main_requests()
        # Before the scan: the gateway flushes its session and logs as it stops.
        check("the Hermes gateway for the throwaway home stopped", stop_hermes(home, env, work))
        check("hermes chat ran to completion", cli.returncode == 0,
              cli.stderr.decode(errors="replace")[-1500:])
        results = tool_results(requests)
        (work / "tool_results.json").write_text(json.dumps(results, indent=1))  # for --keep debugging
        joined = "\n".join(results)
        check("the model received all five tool results", len(results) >= 5, f"{len(results)} results")
        parsed = [result_json(r) for r in results] + [{}] * 5
        decoy, real = parsed[1], parsed[2]
        results += [""] * 5
        check("an item bound to another origin is refused by Hermes", decoy.get("error_type") == "origin_mismatch",
              json.dumps(decoy)[:300])
        check("browser_vault filled and submitted in one atomic step",
              real.get("success") is True and real.get("submitted") is True, json.dumps(real)[:300])
        check("the site answered the submit (fake user rejected)", "Your username is invalid!" in joined,
              joined[-600:])
        check("browser_console is refused (not offered in this profile; disabled by name)",
              "agent.disabled_tools" in results[4] or "'browser_console' does not exist" in results[4],
              results[4][:300])

        status, tabs = api(args.port, key, "GET", f"/tabs?userId={USER_ID}")
        tab = next((t for t in (tabs or {}).get("tabs", []) if t.get("vaultTainted")), None) if status == 200 else None
        check("the service lists the filled tab as vaultTainted", tab is not None, json.dumps(tabs)[:300])
        if tab:
            tid = tab["tabId"]
            status, body = api(args.port, key, "POST", f"/tabs/{tid}/evaluate",
                               {"userId": USER_ID, "expression": "document.querySelector('#password').value"})
            check("evaluate on the tainted tab is refused (423)", status == 423, f"{status} {body}")
            status, body = api(args.port, key, "GET", f"/tabs/{tid}/screenshot?userId={USER_ID}")
            check("screenshot of the tainted tab is refused (423)", status == 423, f"{status}")
            status, body = api(args.port, key, "GET", f"/tabs/{tid}/snapshot?userId={USER_ID}")
            check("the tainted tab's snapshot still works and does not hold the password",
                  status == 200 and password not in json.dumps(body), f"{status}")
            status, body = api(args.port, key, "POST", f"/tabs/{tid}/vault-login", {
                "userId": USER_ID, "origin": "https://example.com", "submit": True,
                "fields": [{"selector": '[data-hermes-vault-slot-ab="1"]', "value": "x", "role": "password"}]})
            check("the service refuses an origin mismatch (409)",
                  status == 409 and body == {"ok": False, "error": "origin_mismatch"}, f"{status} {body}")

        blobs = {"model requests": json.dumps(requests).encode(), "CLI stdout": cli.stdout, "CLI stderr": cli.stderr,
                 "service log": service_log.read_bytes()}
        for path in home.rglob("*"):
            if path.is_file():
                blobs[str(path.relative_to(work))] = path.read_bytes()
        db_files = [p for p in blobs if p.endswith(("state.db", "state.db-wal"))]
        log_files = [p for p in blobs if "/logs/" in p]
        check("a state DB and logs were written (the scan covers them)", bool(db_files) and bool(log_files),
              f"db={db_files} logs={log_files}")
        # The profile .env holds the service key by design (that is how the plugin authenticates).
        leaks = scan({"password": password}, blobs) + scan(
            {"service key": key}, {k: v for k, v in blobs.items() if not k.endswith("hermes-home/.env")})
        check(f"password and key absent from {len(blobs)} model/CLI/state/log blobs", not leaks, "; ".join(leaks))
    except Exception as exc:  # health: allow BLE001 -- any failure is one failed check, then the cleanup below
        check("verification ran", False, f"{type(exc).__name__}: {exc}")
    finally:
        for pid in processes_for_home(home):
            os.kill(pid, signal.SIGKILL)
        if service is not None:
            stop_service(service)
        time.sleep(1)
        subprocess.run(["pkill", "-f", f"{args.build.resolve()}/camoufox/camoufox-bin"], check=False, timeout=30)
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
        print(json.dumps({"passed": check.passed, "checks": check.results,
                          "temp_dir": str(work) + (" (kept)" if args.keep else " (deleted)")}, indent=1))
    return 0 if check.passed else 1


if __name__ == "__main__":
    sys.exit(main())
