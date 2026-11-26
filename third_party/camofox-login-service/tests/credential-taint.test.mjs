// Unit tests for the credential-tainted-tab guard: node --test tests/
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { beforeEach, test } from 'node:test';

import {
  MASK, clearAll, credentialTaintGuard, installTaintLifecycle, isTainted, markTainted, maskSnapshotText,
  maskStructure, taintedCount,
} from '../overlay/lib/credential-taint.js';

const TAB = '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0';
const OTHER = '11111111-2222-3333-4444-555555555555';

function call(method, path, { query = {} } = {}) {
  const res = new EventEmitter();
  res.statusCode = 200;
  res.sent = undefined;
  res.status = (code) => { res.statusCode = code; return res; };
  res.json = (body) => { res.sent = body; return res; };
  let nexted = false;
  credentialTaintGuard({ method, path, query }, res, () => { nexted = true; });
  return { res, nexted };
}

beforeEach(() => clearAll());

test('an untainted tab passes every route untouched', () => {
  for (const [method, action] of [['POST', 'evaluate'], ['GET', 'screenshot'], ['GET', 'ax'], ['GET', 'snapshot']]) {
    const { res, nexted } = call(method, `/tabs/${TAB}/${action}`);
    assert.equal(nexted, true);
    res.json({ snapshot: '- textbox "Password": hunter2' });
    assert.equal(res.sent.snapshot, '- textbox "Password": hunter2');
  }
});

test('a tainted tab refuses page reads by default and allows navigation and input', () => {
  markTainted(TAB, 'u1');
  const refused = [['POST', 'evaluate'], ['GET', 'screenshot'], ['GET', 'ax'], ['GET', 'actionables'],
    ['POST', 'extract'], ['POST', 'init-script'], ['GET', 'images'], ['GET', 'downloads'],
    ['POST', 'fetch-current-resource'], ['POST', 'upload'], ['GET', 'tables/t1/rows'], ['POST', 'brand-new-route']];
  for (const [method, action] of refused) {
    const { res, nexted } = call(method, `/tabs/${TAB}/${action}`);
    assert.equal(nexted, false, `${method} ${action} must be refused`);
    assert.equal(res.statusCode, 423);
    assert.deepEqual(res.sent, { ok: false, error: 'credential_tainted' });
  }
  for (const [method, action] of [['POST', 'navigate'], ['POST', 'click'], ['POST', 'type'], ['POST', 'press'],
    ['GET', 'snapshot'], ['POST', 'vault-login'], ['DELETE', '']]) {
    assert.equal(call(method, `/tabs/${TAB}${action ? `/${action}` : ''}`).nexted, true, `${method} ${action}`);
  }
  assert.equal(call('POST', `/tabs/${OTHER}/evaluate`).nexted, true); // only the tainted tab
});

test('snapshots of a tainted tab mask every form value, text and structure alike', () => {
  markTainted(TAB, 'u1');
  const { res } = call('GET', `/tabs/${TAB}/snapshot`);
  res.json({
    snapshot: '- textbox "Username" [e1]: tomsmith\n- textbox "Pass:word" [e2]: s3cret!\n'
      + '- combobox "Country": Wales\n- button "Login" [e3]\n- heading "Welcome" [level=1]',
    structure: { forms: [{ fields: [{ name: 'password', value: 's3cret!' }, { name: 'empty', value: '' }] }] },
    url: 'https://example.com/secure',
  });
  assert.ok(!res.sent.snapshot.includes('s3cret!') && !res.sent.snapshot.includes('tomsmith'));
  assert.equal(res.sent.snapshot.split(MASK).length - 1, 3);
  assert.ok(res.sent.snapshot.includes('- button "Login" [e3]') && res.sent.snapshot.includes('- heading "Welcome"'));
  assert.deepEqual(res.sent.structure.forms[0].fields, [{ name: 'password', value: MASK }, { name: 'empty', value: '' }]);
});

test('the legacy /snapshot route masks a tainted targetId', () => {
  markTainted(TAB, 'u1');
  const { res } = call('GET', '/snapshot', { query: { targetId: TAB } });
  res.json({ snapshot: '- textbox "Password": hunter2' });
  assert.equal(res.sent.snapshot, `- textbox "Password": ${MASK}`);
});

test('GET /tabs reports vaultTainted and /health advertises the capability', () => {
  markTainted(TAB, 'u1');
  let { res } = call('GET', '/tabs');
  res.json({ running: true, tabs: [{ tabId: TAB }, { tabId: OTHER }] });
  assert.deepEqual(res.sent.tabs, [{ tabId: TAB, vaultTainted: true }, { tabId: OTHER }]);
  ({ res } = call('GET', '/health'));
  res.json({ ok: true });
  assert.deepEqual(res.sent, { ok: true, capabilities: ['vault-login'] });
});

test('closing the tab, its session or the browser clears the taint; navigation does not', () => {
  const events = new EventEmitter();
  installTaintLifecycle(events);
  markTainted(TAB, 'u1');
  call('POST', `/tabs/${TAB}/navigate`).res.json({ ok: true });
  assert.equal(isTainted(TAB), true);

  const { res } = call('DELETE', `/tabs/${TAB}`);
  res.emit('finish');
  assert.equal(isTainted(TAB), false);

  markTainted(TAB, 'u1');
  markTainted(OTHER, 'u2');
  events.emit('session:destroyed', { userId: 'u1' });
  assert.equal(isTainted(TAB), false);
  assert.equal(isTainted(OTHER), true);
  events.emit('browser:closed', {});
  assert.equal(taintedCount(), 0);
});

test('a failed DELETE keeps the taint', () => {
  markTainted(TAB, 'u1');
  const { res } = call('DELETE', `/tabs/${TAB}`);
  res.statusCode = 500;
  res.emit('finish');
  assert.equal(isTainted(TAB), true);
});

test('maskSnapshotText leaves lines without a printed value alone', () => {
  const text = '- textbox "Email" [e1]\n- link "Forgot: password?" [e2]\n- text: hello';
  assert.equal(maskSnapshotText(text), text);
  assert.deepEqual(maskStructure([{ value: 'x' }, 'value']), [{ value: MASK }, 'value']);
});
