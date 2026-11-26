# camofox-login: the login browser, as its own OS user

The browser that receives vault passwords runs on this server as the system user `camofox-login`,
listening on `127.0.0.1:9390` only. Its files, browser profile, cookies and access key belong to that user
(`/var/lib/camofox-login`, mode 0700), so neither the Hermes agent (whose terminal, code and file tools run on
the CUA) nor the `hermes` user can read them. Hermes talks to it with an access key; Hermes' copy is
`/home/hermes/.config/camofox-login/access-key` (0600).

The service is camofox-browser v1.19.0 (pinned commit) with the overlay in
`third_party/camofox-login-service`: `POST /tabs/:id/vault-login` fills and submits a login in one step,
and a tab it filled is credential-tainted until closed (page scripts, screenshots and the other page reads
are refused with 423; snapshots mask every form value). Contract:
`third_party/camofox-plugin/docs/vault-login-endpoint.md`.

Nothing here touches port 9380, the `camofox-cua-forward` tunnel, the live Hermes install or `~/.hermes`.

## Install (owner, with sudo)

From a checkout of the `strict-vault-fill` branch (here: the Orca worktree):

```sh
cd /home/hermes/orca/workspaces/hermes-agent/strict-vault-fill
sudo deploy/camofox-login/install.sh
```

It needs network access to github.com and nodejs.org (it downloads the pinned upstream, a pinned
Node v22.22.2 and the pinned Camoufox build, each checked against a fixed commit or SHA-256), and takes a
few minutes. It builds as `camofox-login`, never as root, and never prints the key. Re-running it upgrades
in place and keeps the key; `--rotate-key` replaces it (and Hermes' copy).

## Check it (owner)

```sh
systemctl status camofox-login --no-pager
curl -s http://127.0.0.1:9390/health | python3 -c 'import json,sys; print(json.load(sys.stdin)["capabilities"])'
#   -> ['vault-login']
sudo stat -c '%U %a %n' /var/lib/camofox-login /var/lib/camofox-login/access-key
#   -> camofox-login 700 ... / camofox-login 600 ...
stat -c '%U %a %n' ~/.config/camofox-login ~/.config/camofox-login/access-key
#   -> hermes 700 ... / hermes 600 ...
cat /var/lib/camofox-login/access-key          # as hermes: Permission denied (expected)
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9390/tabs?userId=x   # 401 without the key
sudo systemd-analyze security camofox-login --no-pager | tail -1
journalctl -u camofox-login -n 30 --no-pager    # logs carry tab ids and paths, never a value
```

## Point the `vault-login` Hermes profile at it (owner)

Needs a Hermes built from this branch (it has `agent.disabled_tools`, the atomic-fill seam and the
lasting redaction registry) and the patched Camofox plugin from `third_party/camofox-plugin`.

```sh
hermes profile create vault-login
PROFILE_DIR=~/.hermes/profiles/vault-login      # `hermes profile show vault-login` prints it too
cp third_party/camofox-plugin/docs/vault-login-profile.yaml "$PROFILE_DIR/config.yaml"   # keep its _config_version line
( umask 077
  { echo CAMOFOX_URL=http://127.0.0.1:9390
    printf 'CAMOFOX_API_KEY=%s\n' "$(cat ~/.config/camofox-login/access-key)"; } >> "$PROFILE_DIR/.env" )
```

Then install the Camofox plugin into that profile. Hermes accepts a browser page backend only from a
plugin installed from the plugin catalog at a reviewed pin, so the patched plugin has to reach Hermes that
way: publish `third_party/camofox-plugin` to the official plugins repo (or your fork of the catalog) and
`hermes -p vault-login plugins install camofox`. Until then the profile can drive the browser but
`browser_vault` stays unavailable there (fail closed).

Bitwarden: unlock only from an interactive `hermes -p vault-login` TUI session (or a gateway prompt in that
process). No other profile should enable the vault.

## Roll back (owner)

```sh
sudo deploy/camofox-login/uninstall.sh           # stop, disable, remove the unit and /opt/camofox-login
sudo deploy/camofox-login/uninstall.sh --purge   # also the user, /var/lib/camofox-login and hermes' key copy
```

Then delete the profile (`hermes profile delete vault-login`) if it was created.

## What is where

| path | owner, mode | what |
|---|---|---|
| `/opt/camofox-login/{app,camoufox,node,bin}` | root, read-only | the build (`BUILD_INFO` says which) |
| `/var/lib/camofox-login` | camofox-login, 0700 | home and state: `access-key` (0600), `profiles/`, `cookies/`, `cache/` |
| `/etc/systemd/system/camofox-login.service` | root, 0644 | the unit: 127.0.0.1:9390, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, no capabilities, only tcp:9390 may be bound |
| `~hermes/.config/camofox-login/access-key` | hermes, 0600 (dir 0700) | Hermes' copy of the key |

## Verify without sudo (developer)

`verify_local.py` runs the same build as the calling user on a spare loopback port with a throwaway key and
drives this checkout's Hermes CLI against it (scripted fake model, synthetic local-vault login on
https://the-internet.herokuapp.com/login). It deletes everything it made.

```sh
BUILD="$(mktemp -d)/camofox-login-build"
third_party/camofox-login-service/build.sh "$BUILD"
python deploy/camofox-login/verify_local.py --build "$BUILD" --port 9391 --systemd-user
rm -rf "$(dirname "$BUILD")"
```
