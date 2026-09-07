const express = require('express');
const fetch = require('node-fetch');

/**
 * OpenBao (Vault-compatible) sidecar over the REST API. Verified gotchas:
 *  - Auth is the header "X-Vault-Token: <token>" (canonical; Bearer also works).
 *    Base path /v1.
 *  - /v1/sys/health + /v1/sys/seal-status need NO token; health uses HTTP STATUS
 *    to signal state (200 active, 429 standby, 501 uninit, 503 sealed) — so a
 *    503 with a valid JSON body is NOT an error, we return it.
 *  - KV v2 path structure: read/write/delete use /{mount}/data/{path}; list uses
 *    /{mount}/metadata/{path}. A read response is DOUBLE-NESTED (data.data =
 *    secret, data.metadata = version info). Write body wraps in {data:{...}}.
 *  - list is a custom HTTP verb LIST (node-fetch supports method:'LIST').
 *  - A newly created token is at auth.client_token (NOT data).
 *
 * Env:
 *   OPENBAO_BASE_URL   e.g. http://localhost:8200
 *   OPENBAO_TOKEN      a token
 */
function baseUrl() {
  const u = process.env.OPENBAO_BASE_URL;
  if (!u) throw new Error('OPENBAO_BASE_URL not set');
  return u.replace(/\/$/, '');
}
function token() {
  const t = process.env.OPENBAO_TOKEN;
  if (!t) throw new Error('OPENBAO_TOKEN not set');
  return t;
}

async function bao(path, opts = {}) {
  const headers = { Accept: 'application/json', ...(opts.headers || {}) };
  if (!opts.noAuth) headers['X-Vault-Token'] = token();
  let body;
  if (opts.json !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(opts.json); }
  const res = await fetch(`${baseUrl()}/v1${path}`, { method: opts.method || 'GET', headers, body });
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch (_e) { json = text ? { raw: text.slice(0, 200) } : null; }
  // health/seal-status use HTTP status to convey state — return the body regardless
  if (opts.statusOk) return { httpStatus: res.status, ...(json || {}) };
  if (!res.ok) {
    const err = new Error((json && (Array.isArray(json.errors) ? json.errors.join('; ') : JSON.stringify(json).slice(0, 200))) || `OpenBao ${res.status}`);
    err.statusCode = res.status; err.code = 'openbao_error';
    throw err;
  }
  if (res.status === 204) return { ok: true };
  return json ?? { ok: true };
}

const tools = [
  {
    name: 'openbao.getHealth',
    description: 'Get health (no token). Status is in the body: initialized + sealed. httpStatus 200=active,429=standby,501=uninit,503=sealed.',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => bao('/sys/health', { noAuth: true, statusOk: true }),
  },
  {
    name: 'openbao.getSealStatus',
    description: 'Get seal status (no token).',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => bao('/sys/seal-status', { noAuth: true, statusOk: true }),
  },
  {
    name: 'openbao.readSecret',
    description: 'Read a KV v2 secret. mount = the KV mount (e.g. "secret"), path = logical path. Secret is under data.data.',
    input_schema: { type: 'object', required: ['mount', 'path'], properties: { mount: { type: 'string' }, path: { type: 'string' }, version: { type: 'integer' } } },
    required_scope: 'read',
    handler: (p) => bao(`/${encodeURIComponent(p.mount)}/data/${p.path.split('/').map(encodeURIComponent).join('/')}${p.version ? `?version=${p.version}` : ''}`),
  },
  {
    name: 'openbao.writeSecret',
    description: 'Write a KV v2 secret. data is the key-value object (wrapped in {data:...} for you). cas for check-and-set.',
    input_schema: { type: 'object', required: ['mount', 'path', 'data'], properties: { mount: { type: 'string' }, path: { type: 'string' }, data: { type: 'object' }, cas: { type: 'integer' } } },
    required_scope: 'write',
    handler: (p) => { const body = { data: p.data }; if (p.cas !== undefined) body.options = { cas: p.cas }; return bao(`/${encodeURIComponent(p.mount)}/data/${p.path.split('/').map(encodeURIComponent).join('/')}`, { method: 'POST', json: body }); },
  },
  {
    name: 'openbao.deleteSecret',
    description: 'Soft-delete the latest version of a KV v2 secret.',
    input_schema: { type: 'object', required: ['mount', 'path'], properties: { mount: { type: 'string' }, path: { type: 'string' } } },
    required_scope: 'write',
    handler: async (p) => { await bao(`/${encodeURIComponent(p.mount)}/data/${p.path.split('/').map(encodeURIComponent).join('/')}`, { method: 'DELETE' }); return { deleted: true, path: p.path }; },
  },
  {
    name: 'openbao.listSecrets',
    description: 'List keys under a KV v2 path (uses the /metadata/ path + LIST verb). Folders end with /.',
    input_schema: { type: 'object', required: ['mount'], properties: { mount: { type: 'string' }, path: { type: 'string' } } },
    required_scope: 'read',
    handler: (p) => { const sub = p.path ? p.path.split('/').map(encodeURIComponent).join('/') : ''; return bao(`/${encodeURIComponent(p.mount)}/metadata/${sub}`, { method: 'LIST' }); },
  },
  {
    name: 'openbao.listMounts',
    description: 'List the mounted secret engines. Check options.version==="2" for KV v2.',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => bao('/sys/mounts'),
  },
  {
    name: 'openbao.listAuthMethods',
    description: 'List the enabled auth methods.',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => bao('/sys/auth'),
  },
  {
    name: 'openbao.listPolicies',
    description: 'List ACL policy names.',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => bao('/sys/policies/acl'),
  },
  {
    name: 'openbao.readPolicy',
    description: 'Read an ACL policy by name.',
    input_schema: { type: 'object', required: ['name'], properties: { name: { type: 'string' } } },
    required_scope: 'read',
    handler: (p) => bao(`/sys/policies/acl/${encodeURIComponent(p.name)}`),
  },
  {
    name: 'openbao.lookupSelf',
    description: 'Look up the current token (policies, ttl, accessor).',
    input_schema: { type: 'object', properties: {} },
    required_scope: 'read',
    handler: () => bao('/auth/token/lookup-self'),
  },
  {
    name: 'openbao.createToken',
    description: 'Create a child token. The new token is in auth.client_token.',
    input_schema: { type: 'object', properties: { policies: { type: 'array' }, ttl: { type: 'string' }, renewable: { type: 'boolean' }, num_uses: { type: 'integer' }, meta: { type: 'object' } } },
    required_scope: 'write',
    handler: (p) => { const body = {}; for (const k of ['policies', 'ttl', 'renewable', 'num_uses', 'meta']) if (p[k] !== undefined) body[k] = p[k]; return bao('/auth/token/create', { method: 'POST', json: body }); },
  },
  {
    name: 'openbao.lookupLease',
    description: 'Look up a lease by id.',
    input_schema: { type: 'object', required: ['lease_id'], properties: { lease_id: { type: 'string' } } },
    required_scope: 'read',
    handler: (p) => bao('/sys/leases/lookup', { method: 'PUT', json: { lease_id: p.lease_id } }),
  },
];

function loadPro() {
  try {
    const Pro = require('openbao-ai-connect-pro');
    return typeof Pro === 'function' ? Pro({ bao }) : (Array.isArray(Pro) ? Pro : []);
  } catch (_e) { return []; }
}

function buildManifest(all) {
  return {
    protocol: 'servio/1.0',
    plugin: { slug: 'openbao-ai-connect', name: 'OpenBao AI Connect', version: require('../package.json').version },
    tools: all.map((t) => ({ name: t.name, description: t.description, input_schema: t.input_schema, required_scope: t.required_scope })),
  };
}

function createApp() {
  const app = express();
  app.use(express.json({ limit: '3mb' }));
  const all = [...tools, ...loadPro()];
  const byName = Object.fromEntries(all.map((t) => [t.name, t]));
  app.get('/api/aiconnect-manifest', (req, res) => res.json(buildManifest(all)));
  app.post('/api/aiconnect-tools/:name', async (req, res) => {
    const t = byName[req.params.name];
    if (!t) return res.status(404).json({ success: false, code: 'not_found', error: 'Tool not found' });
    try { res.json({ success: true, data: await t.handler(req.body || {}) }); }
    catch (err) { res.status(err.statusCode || 500).json({ success: false, code: err.code || 'error', error: err.message }); }
  });
  app.get('/health', (req, res) => res.json({ ok: true, tools: all.length }));
  return app;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3214);
  createApp().listen(port, '0.0.0.0', () => console.log(`OpenBao AI Connect on ${port}`));
}

module.exports = { createApp, bao, tools };
