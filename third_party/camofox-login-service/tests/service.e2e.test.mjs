// End-to-end: the built service (build.sh output) with a real Camoufox, against a local login page.
//   CAMOFOX_LOGIN_BUILD=/path/to/build node --test tests/
// Skipped without CAMOFOX_LOGIN_BUILD. Synthetic credentials only; everything lives in a temp dir.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';

const BUILD = process.env.CAMOFOX_LOGIN_BUILD;
const SKIP = !BUILD && 'set CAMOFOX_LOGIN_BUILD to a build.sh output to run';
const KEY = crypto.randomBytes(24).toString('hex');
const PASSWORD = `pw-${crypto.randomBytes(12).toString('base64url')}`;
const USER = 'synthetic-user';
const STAMP = 'data-hermes-vault-slot-0a1b2c3d';

let site, sitePort, service, servicePort, tmp, logs = '';

function freePort() {
  return new Promise((resolve) => {
    const srv = http.createServer().listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

// /login: a plain form. /authenticate: the "logged-in" page, which keeps the password in a control
// (the way an SPA's state can) so the masking has something to hide.
function startSite(port) {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      if (req.method === 'POST' && req.url === '/authenticate') {
        let body = '';
        req.on('data', (c) => { body += c; });
        req.on('end', () => {
          const form = new URLSearchParams(body);
          const ok = form.get('username') === USER && form.get('password') === PASSWORD;
          res.setHeader('Content-Type', 'text/html');
          res.end(`<!doctype html><title>Secure</title><h1>${ok ? 'Welcome' : 'Denied'}</h1>
            <label>Kept <input id="kept" value="${form.get('password') || ''}"></label>`);
        });
        return;
      }
      res.setHeader('Content-Type', 'text/html');
      res.end(`<!doctype html><title>Login</title><form method="POST" action="/authenticate">
        <label>Username <input id="username" name="username" autocomplete="username"></label>
        <label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label>
        <button type="submit">Login</button></form>`);
    }).listen(port, '127.0.0.1', () => resolve(srv));
  });
}

async function api(method, route, body) {
  const res = await fetch(`http://127.0.0.1:${servicePort}${route}`, {
    method,
    headers: { Authorization: `Bearer ${KEY}`, 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    redirect: 'manual',
  });
  const type = res.headers.get('content-type') || '';
  return { status: res.status, body: type.includes('json') ? await res.json() : await res.arrayBuffer() };
}

async function openLoginTab(userId, host = '127.0.0.1') {
  const created = await api('POST', '/tabs', { userId, sessionKey: 'login', url: `http://${host}:${sitePort}/login` });
  assert.equal(created.status, 200, JSON.stringify(created.body));
  const tabId = created.body.tabId;
  // What Hermes's inspection does before the fill: stamp the controls (a page script, allowed while
  // the tab is still clean).
  const stamped = await api('POST', `/tabs/${tabId}/evaluate`, {
    userId,
    expression: `(() => { document.getElementById('username').setAttribute('${STAMP}', '0');
      document.getElementById('password').setAttribute('${STAMP}', '1'); return true; })()`,
  });
  assert.equal(stamped.status, 200, JSON.stringify(stamped.body));
  return tabId;
}

function loginBody(userId, origin, overrides = {}) {
  return {
    userId, origin, submit: true,
    fields: [
      { selector: `[${STAMP}="0"]`, value: USER, role: 'identifier' },
      { selector: `[${STAMP}="1"]`, value: PASSWORD, role: 'password' },
    ],
    ...overrides,
  };
}

before(async () => {
  if (SKIP) return;
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'camofox-login-e2e-'));
  [sitePort, servicePort] = [await freePort(), await freePort()];
  site = await startSite(sitePort);
  service = spawn(process.execPath, ['server.js'], {
    cwd: path.join(BUILD, 'app'),
    env: {
      PATH: process.env.PATH, HOME: tmp, NODE_ENV: 'production',
      CAMOFOX_PORT: String(servicePort), CAMOFOX_BIND_HOST: '127.0.0.1', CAMOFOX_ACCESS_KEY: KEY,
      CAMOUFOX_INSTALL_DIR: path.join(BUILD, 'camoufox'), CAMOFOX_DISABLE_DEFAULT_ADDONS: 'true',
      CAMOFOX_CRASH_REPORT_ENABLED: 'false', CAMOFOX_PROFILE_DIR: path.join(tmp, 'profiles'),
      CAMOFOX_COOKIES_DIR: path.join(tmp, 'cookies'), CAMOFOX_UPLOADS_DIR: path.join(tmp, 'uploads'),
      CAMOFOX_TRACES_DIR: path.join(tmp, 'traces'), TMPDIR: tmp,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  service.stdout.on('data', (d) => { logs += d; });
  service.stderr.on('data', (d) => { logs += d; });
  for (let i = 0; i < 120; i++) {
    try {
      if ((await fetch(`http://127.0.0.1:${servicePort}/health`)).ok) return;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`service did not start:\n${logs}`);
});

after(async () => {
  if (SKIP) return;
  service?.kill('SIGTERM');
  await new Promise((r) => (service?.exitCode !== null ? r() : service.once('exit', r)));
  site?.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('health advertises vault-login; the key gates every tab route', { skip: SKIP }, async () => {
  const health = await (await fetch(`http://127.0.0.1:${servicePort}/health`)).json();
  assert.deepEqual(health.capabilities, ['vault-login']);
  const anon = await fetch(`http://127.0.0.1:${servicePort}/tabs/x/vault-login`, { method: 'POST' });
  assert.equal(anon.status, 401);
});

test('atomic fill submits, taints the tab, and nothing reads the password back', { skip: SKIP }, async () => {
  const tabId = await openLoginTab('e2e-user');
  const origin = `http://127.0.0.1:${sitePort}`;
  const filled = await api('POST', `/tabs/${tabId}/vault-login`, loginBody('e2e-user', origin));
  assert.equal(filled.status, 200, JSON.stringify(filled.body));
  assert.deepEqual(filled.body, { ok: true, url: `${origin}/authenticate` });

  const evaluate = await api('POST', `/tabs/${tabId}/evaluate`, { userId: 'e2e-user', expression: 'document.getElementById("kept").value' });
  assert.equal(evaluate.status, 423);
  assert.deepEqual(evaluate.body, { ok: false, error: 'credential_tainted' });
  for (const route of ['screenshot', 'ax', 'actionables', 'images']) {
    const read = await api('GET', `/tabs/${tabId}/${route}?userId=e2e-user`);
    assert.equal(read.status, 423, route);
  }

  const snap = await api('GET', `/tabs/${tabId}/snapshot?userId=e2e-user`);
  assert.equal(snap.status, 200);
  assert.ok(snap.body.snapshot.includes('Welcome'), snap.body.snapshot); // the login really went through
  assert.ok(snap.body.snapshot.includes('«masked»'), snap.body.snapshot);
  assert.ok(!JSON.stringify(snap.body).includes(PASSWORD), 'snapshot leaked the password');

  // Navigating inside the tab keeps the taint.
  assert.equal((await api('POST', `/tabs/${tabId}/navigate`, { userId: 'e2e-user', url: `${origin}/login` })).status, 200);
  assert.equal((await api('POST', `/tabs/${tabId}/evaluate`, { userId: 'e2e-user', expression: '1' })).status, 423);

  const listed = await api('GET', '/tabs?userId=e2e-user');
  assert.equal(listed.body.tabs.find((t) => t.tabId === tabId).vaultTainted, true);

  assert.equal((await api('DELETE', `/tabs/${tabId}?userId=e2e-user`)).status, 200);
  const fresh = await openLoginTab('e2e-user'); // a new tab is clean
  assert.equal((await api('POST', `/tabs/${fresh}/evaluate`, { userId: 'e2e-user', expression: '1' })).status, 200);
});

test('an origin mismatch writes nothing and does not taint', { skip: SKIP }, async () => {
  const tabId = await openLoginTab('e2e-origin');
  const refused = await api('POST', `/tabs/${tabId}/vault-login`, loginBody('e2e-origin', `http://localhost:${sitePort}`));
  assert.equal(refused.status, 409);
  assert.deepEqual(refused.body, { ok: false, error: 'origin_mismatch' });
  const value = await api('POST', `/tabs/${tabId}/evaluate`, { userId: 'e2e-origin', expression: 'document.getElementById("password").value' });
  assert.equal(value.status, 200);
  assert.equal(value.body.result, '');
});

test('malformed requests and free selectors are refused with fixed codes', { skip: SKIP }, async () => {
  const tabId = await openLoginTab('e2e-bad');
  const origin = `http://127.0.0.1:${sitePort}`;
  const cases = [
    [loginBody('e2e-bad', origin, { fields: [{ selector: '#password', value: PASSWORD, role: 'password' }] }), 400, 'bad_request'],
    [loginBody('e2e-bad', origin, { fields: [{ selector: `[${STAMP}="9"]`, value: PASSWORD, role: 'password' }] }), 422, 'field_not_found'],
    [loginBody('e2e-bad', origin, { origin: 'javascript:alert(1)' }), 400, 'bad_request'],
  ];
  for (const [body, status, code] of cases) {
    const res = await api('POST', `/tabs/${tabId}/vault-login`, body);
    assert.equal(res.status, status, JSON.stringify(res.body));
    assert.deepEqual(res.body, { ok: false, error: code });
  }
  const missing = await api('POST', '/tabs/00000000-0000-0000-0000-000000000000/vault-login', loginBody('e2e-bad', origin));
  assert.deepEqual([missing.status, missing.body.error], [404, 'tab_not_found']);
});

test('the service log never contains the password or the key', { skip: SKIP }, () => {
  assert.ok(logs.includes('vault-login'), 'expected the route to log its (value-free) line');
  assert.ok(!logs.includes(PASSWORD), 'password in service log');
  assert.ok(!logs.includes(KEY), 'access key in service log');
});
