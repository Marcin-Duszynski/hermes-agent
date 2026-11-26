/**
 * Credential-tainted tabs (camofox-login overlay; contract:
 * third_party/camofox-plugin/docs/vault-login-endpoint.md, section 3).
 *
 * A tab becomes tainted the moment POST /tabs/:id/vault-login starts writing into it, and stays
 * tainted until it is closed: a single-page app can keep the password in memory after the submit,
 * so navigating inside the tab does not clear it.
 *
 * `credentialTaintGuard` is mounted by the overlay patch right after the access-key middleware,
 * i.e. before every core route. On a tainted tab it is DEFAULT-DENY: only the routes in
 * TAINTED_ALLOWED pass (navigation and input, plus a masked snapshot); everything else under
 * /tabs/:id (evaluate, screenshot, ax, actionables, extract, init-script, images, downloads, ...)
 * answers 423 credential_tainted. Responses that pass are post-processed: snapshot text has every
 * form control's value masked and page-structure `value` fields are masked; GET /tabs reports
 * `vaultTainted`; GET /health advertises the `vault-login` capability.
 */

export const CAPABILITIES = Object.freeze(['vault-login']);
export const MASK = '«masked»';

// tabId -> userId (normalized as the caller sent it). Tab ids are UUIDs and never reused.
const tainted = new Map();

export function markTainted(tabId, userId) {
  if (tabId) tainted.set(String(tabId), String(userId || ''));
}

export function isTainted(tabId) {
  return tabId != null && tainted.has(String(tabId));
}

export function clearTab(tabId) {
  tainted.delete(String(tabId));
}

export function clearUser(userId) {
  for (const [tabId, owner] of tainted) if (owner === String(userId)) tainted.delete(tabId);
}

export function clearAll() {
  tainted.clear();
}

export function taintedCount() {
  return tainted.size;
}

/** Forget tabs that are gone: hygiene only (a closed tab's id is never reused). */
export function installTaintLifecycle(events) {
  events.on('tab:destroyed', ({ tabId } = {}) => clearTab(tabId));
  events.on('session:destroyed', ({ userId } = {}) => clearUser(userId));
  events.on('browser:closed', () => clearAll());
}

// Routes a tainted tab still serves: METHOD + the action segment after /tabs/:id ('' = the tab).
const TAINTED_ALLOWED = new Set([
  'DELETE ',
  'GET snapshot', 'GET links', 'GET stats',
  'POST navigate', 'POST click', 'POST type', 'POST press', 'POST scroll', 'POST back', 'POST forward',
  'POST refresh', 'POST wait', 'POST select', 'POST activate', 'POST viewport', 'POST mouse-wheel',
  'POST drag', 'POST vault-login',
]);

// Accessibility-snapshot lines of form controls that print a value: `- textbox "Password" [e3]: hunter2`.
const VALUE_LINE = /^(\s*-\s*(?:textbox|searchbox|combobox|spinbutton)\b[^:\n]*?(?:"[^"\n]*")?[^:\n]*):[ \t]*\S.*$/gm;

export function maskSnapshotText(text) {
  return typeof text === 'string' ? text.replace(VALUE_LINE, (_m, head) => `${head}: ${MASK}`) : text;
}

/** Page-structure objects carry `value` (input values, select options): mask every one. */
export function maskStructure(node) {
  if (Array.isArray(node)) return node.map(maskStructure);
  if (!node || typeof node !== 'object') return node;
  const out = {};
  for (const [key, val] of Object.entries(node)) {
    out[key] = key === 'value' && val != null && val !== '' ? MASK : maskStructure(val);
  }
  return out;
}

function maskBody(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return body;
  const out = { ...body };
  if ('snapshot' in out) out.snapshot = maskSnapshotText(out.snapshot);
  if ('structure' in out) out.structure = maskStructure(out.structure);
  return out;
}

function refuse(res) {
  return res.status(423).json({ ok: false, error: 'credential_tainted' });
}

function wrapJson(res, transform) {
  const original = res.json.bind(res);
  res.json = (body) => original(transform(body));
}

// /tabs/<id>[/<action>[/...]]; "group" and "open" are collection routes, not tab ids.
const TAB_PATH = /^\/tabs\/([^/]+)(?:\/([^/]+))?(\/.*)?$/;

export function credentialTaintGuard(req, res, next) {
  const path = req.path;

  if (req.method === 'GET' && path === '/health') {
    wrapJson(res, (body) => (body && typeof body === 'object' ? { ...body, capabilities: [...CAPABILITIES] } : body));
    return next();
  }
  if (req.method === 'GET' && path === '/tabs') {
    wrapJson(res, (body) => {
      if (!body || !Array.isArray(body.tabs)) return body;
      return { ...body, tabs: body.tabs.map((t) => (t && isTainted(t.tabId) ? { ...t, vaultTainted: true } : t)) };
    });
    return next();
  }
  // Legacy OpenClaw routes address the tab by targetId: /snapshot masks; /act has no read actions.
  if (req.method === 'GET' && path === '/snapshot') {
    if (isTainted(req.query?.targetId)) wrapJson(res, maskBody);
    return next();
  }

  const match = TAB_PATH.exec(path);
  if (!match || match[1] === 'group' || match[1] === 'open' || !isTainted(match[1])) return next();
  const [, tabId, action = '', rest] = match;
  if (rest || !TAINTED_ALLOWED.has(`${req.method} ${action}`)) return refuse(res);
  if (req.method === 'DELETE' && action === '') {
    res.on('finish', () => { if (res.statusCode < 400) clearTab(tabId); });
  } else {
    wrapJson(res, maskBody);
  }
  return next();
}
