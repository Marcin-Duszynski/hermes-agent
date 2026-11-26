# camofox-login-service

The login browser: [camofox-browser](https://github.com/jo-inc/camofox-browser) pinned at v1.19.0
(`UPSTREAM`), plus an overlay implementing `third_party/camofox-plugin/docs/vault-login-endpoint.md`.
Deployed as its own OS user by `deploy/camofox-login/install.sh`.

| file | what |
|---|---|
| `UPSTREAM` | repo, tag and commit `build.sh` insists on; the Camoufox release it ships (Linux ARM64 and x86_64) |
| `patches/0001-mount-credential-taint-guard.patch` | the only change to upstream code: `server.js` imports the guard and mounts it right after the access-key middleware, before every route |
| `overlay/lib/credential-taint.js` | the taint registry and the guard: default-deny on tainted tabs (423), masked snapshot text and page-structure values, `vaultTainted` in `GET /tabs`, `capabilities: ["vault-login"]` in `/health` |
| `overlay/plugins/vault-login/` | `POST /tabs/:id/vault-login`: stamp-only selectors, exact origin check, taint before writing, fill + verify, unstamp, submit, clear; fixed error codes only |
| `overlay/camofox.config.json` | plugins: `vault-login` and `persistence` on; `youtube` and `vnc` off (build.sh removes them) |
| `build.sh DEST [NODE_BIN_DIR]` | clone at the pinned commit, apply, copy the overlay, `npm ci --omit=dev` from upstream's lockfile, download the Camoufox zip and check its SHA-256 |
| `tests/` | `credential-taint.test.mjs` (guard, no browser) and `service.e2e.test.mjs` (the built service with a real Camoufox against a local login page) |

Runtime settings that matter (the unit sets them): `CAMOFOX_ACCESS_KEY` (every route but `/health`),
`CAMOFOX_BIND_HOST=127.0.0.1`, `CAMOUFOX_INSTALL_DIR` (the verified build), `CAMOFOX_CRASH_REPORT_ENABLED=false`
(upstream reports crashes by default) and `CAMOFOX_DISABLE_DEFAULT_ADDONS=true` (no unverified add-on download).

## Tests

```sh
node --test tests/*.test.mjs                                  # guard unit tests
BUILD="$(mktemp -d)/build" && ./build.sh "$BUILD"             # ~700 MB, a few minutes
CAMOFOX_LOGIN_BUILD="$BUILD" node --test tests/*.test.mjs     # plus the end-to-end run
```

Upgrading upstream: change `UPSTREAM` (tag, commit, Camoufox release and its two SHA-256 values in
`build.sh`), check the patch still applies and the guard's route allowlist still matches upstream's
`/tabs/:tabId/*` routes, and run the end-to-end test.
