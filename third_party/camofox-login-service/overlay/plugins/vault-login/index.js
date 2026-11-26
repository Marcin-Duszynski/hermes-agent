/**
 * POST /tabs/:tabId/vault-login -- atomic credential fill (camofox-login overlay).
 *
 * Contract: third_party/camofox-plugin/docs/vault-login-endpoint.md, section 2. The caller (Hermes
 * browser_vault) has inspected the form, stamped its controls and checked the saved item's origin; this
 * route re-checks the origin, taints the tab, writes and verifies each value, removes the stamps,
 * submits when asked and answers {ok, url}. No value, selector match or page text ever reaches a
 * response or a log line; errors are fixed codes.
 */

import { installTaintLifecycle, markTainted } from '../../lib/credential-taint.js';

const ROLES = new Set(['identifier', 'password', 'payment', 'address', 'otp']);
// Only the stamps Hermes's inspection writes: no Playwright engine prefixes (text=, xpath=, ...),
// no free CSS that could match a control the caller never inspected.
const STAMP_SELECTOR = /^\[data-hermes-vault-slot-[0-9a-f]{1,32}="\d{1,5}"\]$/;
const MAX_FIELDS = 20;
const MAX_VALUE_CHARS = 4096;
const FIELD_TIMEOUT_MS = 5000;
const SUBMIT_NAVIGATION_TIMEOUT_MS = 15000;
const SETTLE_TIMEOUT_MS = 5000;

class FillError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

function parseBody(body) {
  const { userId, origin, fields, submit } = body || {};
  const ok = typeof userId === 'string' && userId
    && typeof origin === 'string' && /^https?:\/\/[^/?#\s]+$/.test(origin)
    && Array.isArray(fields) && fields.length >= 1 && fields.length <= MAX_FIELDS
    && fields.every((f) => f && typeof f.selector === 'string' && STAMP_SELECTOR.test(f.selector)
      && typeof f.value === 'string' && f.value.length <= MAX_VALUE_CHARS && ROLES.has(f.role))
    && (submit === undefined || typeof submit === 'boolean');
  if (!ok) throw new FillError(400, 'bad_request');
  return { userId, origin, fields, submit: submit === true };
}

function findTab(session, tabId) {
  for (const group of session.tabGroups.values()) {
    if (group.has(tabId)) return group.get(tabId);
  }
  return null;
}

function pageOrigin(page) {
  try {
    return new URL(page.url()).origin;
  } catch {
    return '';
  }
}

async function removeStamps(page) {
  await page.evaluate(() => {
    const walk = (root) => {
      for (const el of root.querySelectorAll('*')) {
        for (const name of el.getAttributeNames()) {
          if (name.startsWith('data-hermes-vault-slot-')) el.removeAttribute(name);
        }
        if (el.shadowRoot) walk(el.shadowRoot);
      }
    };
    walk(document);
  });
}

async function writeField(page, field) {
  const locator = page.locator(field.selector);
  if ((await locator.count()) !== 1) throw new FillError(422, 'field_not_found');
  const handle = await locator.elementHandle({ timeout: FIELD_TIMEOUT_MS });
  const tag = handle ? await handle.evaluate((el) => el.tagName) : '';
  if (tag === 'SELECT') {
    const picked = await locator.selectOption(field.value, { timeout: FIELD_TIMEOUT_MS }).catch(() => []);
    if (!picked.length) throw new FillError(422, 'value_rejected');
  } else if (tag === 'INPUT' || tag === 'TEXTAREA') {
    await locator.fill(field.value, { timeout: FIELD_TIMEOUT_MS });
  } else {
    throw new FillError(422, 'field_not_found');
  }
  if ((await locator.inputValue({ timeout: FIELD_TIMEOUT_MS })) !== field.value) {
    throw new FillError(422, 'value_rejected');
  }
  return handle;
}

async function submitForm(page, handle) {
  const navigated = page.waitForEvent('framenavigated', {
    predicate: (frame) => frame === page.mainFrame(),
    timeout: SUBMIT_NAVIGATION_TIMEOUT_MS,
  }).catch(() => null);
  const viaForm = await handle.evaluate((el) => {
    const form = el.form;
    if (!form) return false;
    if (typeof form.requestSubmit === 'function') form.requestSubmit();
    else form.submit();
    return true;
  });
  if (!viaForm) await handle.press('Enter');
  await navigated;
  await page.waitForLoadState('load', { timeout: SETTLE_TIMEOUT_MS }).catch(() => {});
}

async function clearStillAttached(handles) {
  for (const handle of handles) {
    await handle.evaluate((el) => {
      if (el.isConnected && 'value' in el && el.tagName !== 'SELECT') el.value = '';
    }).catch(() => {});
    await handle.dispose().catch(() => {});
  }
}

export default async function register(app, ctx) {
  installTaintLifecycle(ctx.events);
  const busy = new Set();

  app.post('/tabs/:tabId/vault-login', async (req, res) => {
    const tabId = req.params.tabId;
    let claimed = false;
    try {
      const { userId, origin, fields, submit } = parseBody(req.body);
      const session = ctx.sessions.get(ctx.normalizeUserId(userId));
      const tabState = session && findTab(session, tabId);
      if (!tabState) throw new FillError(404, 'tab_not_found');
      // A Playwright trace of this session would record the filled DOM.
      if (session.tracePath) throw new FillError(409, 'tracing_active');
      if (busy.has(tabId)) throw new FillError(409, 'busy');
      busy.add(tabId);
      claimed = true;
      session.lastAccess = Date.now();

      const { page } = tabState;
      if (pageOrigin(page) !== origin) throw new FillError(409, 'origin_mismatch');
      markTainted(tabId, userId); // before anything is written: a half-done fill still taints

      const handles = [];
      for (const field of fields) handles.push(await writeField(page, field));
      if (pageOrigin(page) !== origin) throw new FillError(409, 'origin_mismatch');
      await removeStamps(page).catch(() => {});
      if (submit) {
        const passwordIndex = fields.findIndex((f) => f.role === 'password');
        await submitForm(page, handles[passwordIndex >= 0 ? passwordIndex : handles.length - 1]);
      }
      await clearStillAttached(handles);
      tabState.refs = new Map(); // refs from before the submit no longer describe the page
      ctx.log('info', 'vault-login', { tabId, userId, fields: fields.length, submitted: submit });
      res.json({ ok: true, url: page.url() });
    } catch (err) {
      const status = err instanceof FillError ? err.status : 500;
      const code = err instanceof FillError ? err.code : 'failed';
      // Never err.message: a Playwright error can quote the value it was filling.
      ctx.log(status >= 500 ? 'error' : 'warn', 'vault-login refused', { tabId, code, errorName: err?.name });
      res.status(status).json({ ok: false, error: code });
    } finally {
      if (claimed) busy.delete(tabId);
    }
  });
}
