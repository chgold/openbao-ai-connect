'use strict';
// node --test test/  - unit tests against a fake OpenBao (no network). Live run: /workspace/platforms/sidecar-instances/qa/plans/openbao.js
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const kit = require('../src/lib/servio-sidecar-kit');
const { createApp } = require('../src/index');
const { ALLOWED, config, v, logicalOfPolicyPath } = require('../src/services/openbaoApi');
const { tools } = require('../src/tools');
const { testUsers, listen, token, call } = require('./helpers');

const seen = []; const TOKEN = 'hvs.TOKEN-QQQ-1234-SECRET';
const KV = { 'pub/app/config': { cm: { api_token: 'FAKE-META-TOKEN-abcDEF123456', contact: 'jane@example.test', owner: 'team' } }, 'pub/app/smtp': {}, 'pub/hidden/note': {}, 'private/pay/salaries': {}, 'pubx/trick': {} };
const POLICIES = { 'sidecar-reader': 'path "secret/metadata/*" { capabilities = ["read","list"] }\npath "sys/policies/acl/*" { capabilities = ["read"] }', 'pub-readers': 'path "secret/data/pub/*" { capabilities = ["read"] }\npath "hr-vault/data/payroll/*" { capabilities = ["read"] }', 'hr-payroll': 'path "hr-vault/data/x" { capabilities = ["read"] }' };
let writer = false; let policyReadable = true;
const DENIED_PREFIX = ['secret/metadata/private', 'secret/metadata/pubx'];
function capsFor(path) {
  if (DENIED_PREFIX.some((d) => path.startsWith(d))) return ['deny'];
  if (writer && /qa-probe/.test(path) && /^secret\/data\//.test(path)) return ['create', 'read', 'update'];
  if (/^secret\/metadata\//.test(path)) return path.endsWith('/') ? ['list'] : ['read', 'list'];
  if (/^sys\/capabilities/.test(path)) return ['update'];
  if (/^(transit\/keys)/.test(path)) return ['read', 'list'];
  if (/^(secret\/config|transit\/keys|secret\/)/.test(path)) return ['read'];
  return ['deny'];
}
function upstream() {
  const srv = http.createServer((req, res) => {
    let raw = ''; req.on('data', (d) => { raw += d; });
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, token: req.headers['x-vault-token'], body: raw });
      const u = new URL(req.url, 'http://x'); const p = u.pathname; const send = (st, body) => { res.writeHead(st, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
      const list = u.searchParams.get('list') === 'true';
      if (p === '/v1/sys/health') return send(200, { initialized: true, sealed: false, standby: false, version: '2.7.4', cluster_name: 'vault-cluster-SECRET', cluster_id: 'id-CLUSTER-SECRET', server_time_utc: 1 });
      if (p === '/v1/sys/seal-status') return send(200, { type: 'shamir', initialized: true, sealed: false, t: 1, n: 1, progress: 0, version: '2.7.4', cluster_name: 'vault-cluster-SECRET', storage_type: 'raft' });
      if (req.headers['x-vault-token'] !== TOKEN) return send(403, { errors: ['permission denied'] });
      if (req.method === 'POST' && p === '/v1/sys/capabilities-self') { const paths = JSON.parse(raw).paths; const d = {}; for (const x of paths) d[x] = capsFor(x); return send(200, { ...d, data: d }); }
      if (req.method !== 'GET') return send(405, { errors: ['no'] });
      if (p === '/v1/auth/token/lookup-self') return send(200, { data: { accessor: 'ACCESSOR-SECRET', id: TOKEN, display_name: 'token-sidecar', policies: writer ? ['default', 'sidecar-reader'] : ['sidecar-reader'], ttl: 1000, renewable: false, orphan: false, type: 'service', path: 'auth/token/create' } });
      if (p === '/v1/sys/mounts') return send(200, { data: { 'secret/': { type: 'kv', options: { version: '2' }, description: 'Public store' }, 'hr-vault/': { type: 'kv', options: { version: '2' }, description: 'HR' }, 'ops-secret/': { type: 'kv', options: { version: '2' }, description: 'ops' }, 'transit/': { type: 'transit', options: {}, description: 'transit' }, 'sys/': { type: 'system' }, 'identity/': { type: 'identity' }, 'cubbyhole/': { type: 'cubbyhole' } } });
      if (p === '/v1/sys/auth') return send(200, { data: { 'token/': { type: 'token', description: 'token' }, 'userpass-ops/': { type: 'userpass', description: 'ops' } } });
      if (p === '/v1/sys/policies/acl' && list) return send(200, { data: { keys: Object.keys(POLICIES).concat(['root']) } });
      if (p.startsWith('/v1/sys/policies/acl/')) { const n = decodeURIComponent(p.split('/')[5]); if (!policyReadable || !(n in POLICIES)) return send(n in POLICIES ? 403 : 404, { errors: [] }); return send(200, { data: { name: n, policy: POLICIES[n] } }); }
      if (p === '/v1/sys/key-status') return send(200, { data: { term: 1, install_time: '2026-01-01T00:00:00Z', encryptions: 5 } });
      if (p === '/v1/secret/config') return send(200, { data: { max_versions: 10, cas_required: false, delete_version_after: '0s' } });
      if (p.startsWith('/v1/secret/metadata')) {
        const sub = decodeURIComponent(p.slice('/v1/secret/metadata'.length)).replace(/^\//, '');
        if (list) { const pre = sub ? `${sub}/` : ''; const kids = [...new Set(Object.keys(KV).filter((k) => k.startsWith(pre)).map((k) => { const rest = k.slice(pre.length); return rest.includes('/') ? rest.split('/')[0] + '/' : rest; }))]; return kids.length ? send(200, { data: { keys: kids } }) : send(404, { errors: [] }); }
        if (DENIED_PREFIX.some((d) => p.startsWith('/v1/' + d))) return send(403, { errors: [] });
        if (!(sub in KV)) return send(404, { errors: [] });
        return send(200, { data: { current_version: 2, oldest_version: 0, created_time: 'a', updated_time: 'b', max_versions: 0, cas_required: false, delete_version_after: '0s', custom_metadata: KV[sub].cm || null, versions: { 1: { created_time: 'a', deletion_time: '', destroyed: false }, 2: { created_time: 'b', deletion_time: '', destroyed: false } } } });
      }
      if (p === '/v1/transit/keys' && list) return send(200, { data: { keys: ['pub-enc', 'hr-key'] } });
      if (p.startsWith('/v1/transit/keys/')) { const n = p.split('/')[4]; return send(200, { data: { name: n, type: 'aes256-gcm96', latest_version: 2, keys: { 1: 1700000000, 2: 1700000001 }, min_decryption_version: 1, public_key: 'PUBKEY-SECRET' } }); }
      if (p.startsWith('/v1/secret/data') || p.startsWith('/v1/hr-vault') || p.startsWith('/v1/ops-secret')) return send(500, { errors: ['the sidecar must never ask for this'] });
      return send(404, { errors: [] });
    });
  });
  return new Promise((r) => srv.listen(0, '127.0.0.1', () => r({ srv, url: `http://127.0.0.1:${srv.address().port}` })));
}
const HIDE = { OPENBAO_HIDDEN_PATHS: 'ops-secret/,secret/pub/hidden/,transit/hr-*,auth/userpass-ops/', OPENBAO_HIDDEN_POLICIES: 'hr-*' };
async function setup(extra = {}) {
  writer = false; policyReadable = true; seen.length = 0;
  const up = await upstream();
  const app = createApp({ upstreamEnv: { OPENBAO_URL: up.url, OPENBAO_TOKEN: TOKEN, ...extra }, env: {}, dataDir: null, users: testUsers(kit), clients: kit.loadClients({}) });
  const s = await listen(app); const tok = await token(s.base, { user: 'reader', scope: 'read' });
  return { up, s, tok, close: () => { s.srv.close(); up.srv.close(); } };
}
const run = async (x, name, body) => { const r = await call(x.s.base, `openbao.${name}`, x.tok, body); return { status: r.status, text: await r.text() }; };
const data = (r) => JSON.parse(r.text).data;
const LEAK = /abcDEF123456|jane@example|ACCESSOR-SECRET|hvs\.TOKEN|SECRET-|PUBKEY|cluster/;

test('manifest: 19 read-only tools, no write / secret-value / token tool', () => {
  const t = tools({ cfg: () => ({}) });
  assert.strictEqual(t.length, 19);
  for (const x of t) { assert.strictEqual(x.required_scope, 'read'); assert.strictEqual(x.input_schema.additionalProperties, false); assert.ok(x.annotations.readOnlyHint); }
  assert.ok(!t.some((x) => /^openbao\.(write|delete|create|update|put|read(Secret)?$|getSecret$|encrypt|decrypt|sign|revoke|rotate|seal|unseal|destroy|renew)/i.test(x.name)));
});

test('no token -> 401; with token tools answer; cluster name / id / accessor / token never come back', async () => {
  const x = await setup();
  try {
    assert.strictEqual((await call(x.s.base, 'openbao.getServerInfo', null, {})).status, 401);
    for (const [n, a] of [['getServerInfo', {}], ['getSealStatus', {}], ['getMyProfile', {}], ['getInstanceSummary', {}], ['getEncryptionKeyStatus', {}]]) { const r = await run(x, n, a); assert.strictEqual(r.status, 200, n); assert.ok(!LEAK.test(r.text), `${n} leaks`); }
    assert.strictEqual(data(await run(x, 'getServerInfo', {})).version, '2.7.4');
  } finally { x.close(); }
});

test('GET only (+ the one capabilities query), only allow-listed shapes, never a data path, token only in the header', async () => {
  const x = await setup(HIDE);
  try {
    for (const [n, a] of [['listMounts', {}], ['listAuthMethods', {}], ['listPolicies', {}], ['getPolicy', { name: 'pub-readers' }], ['listPoliciesForMount', { mount: 'secret' }], ['listSecretPaths', { mount: 'secret', path: 'pub' }], ['getSecretMetadata', { mount: 'secret', path: 'pub/app/config' }], ['searchSecretPaths', { mount: 'secret', query: 'app' }], ['countSecrets', { mount: 'secret' }], ['listTransitKeys', { mount: 'transit' }], ['getTransitKey', { mount: 'transit', name: 'pub-enc' }], ['getKvConfig', { mount: 'secret' }], ['getMount', { mount: 'secret' }], ['checkMyCapabilities', { path: 'secret/metadata/pub' }]]) { const r = await run(x, n, a); assert.strictEqual(r.status, 200, `${n}: ${r.text.slice(0, 120)}`); }
    for (const q of seen) {
      assert.ok(q.method === 'GET' || (q.method === 'POST' && q.url === '/v1/sys/capabilities-self'), `${q.method} ${q.url}`);
      assert.ok(!/\/data\/|\/hr-vault|\/ops-secret|accessors|\/leases|sys\/raw|\/audit/.test(q.url), q.url);
      assert.ok(!/[?&](namespace|wrap-ttl)/.test(q.url));
    }
    assert.ok(ALLOWED.size === 14 && ![...ALLOWED].some((p) => /\/data|accessors|leases|audit/.test(p)));
  } finally { x.close(); }
});

test('write-capable token -> every tool refuses (fail closed); the profile says why; a token that cannot read its policy is refused too', async () => {
  const x = await setup();
  try {
    writer = true;
    const p = await run(x, 'getMyProfile', {}); assert.strictEqual(p.status, 200); assert.strictEqual(data(p).read_only_check.passed, false);
    const r = await run(x, 'listMounts', {}); assert.notStrictEqual(r.status, 200); assert.match(r.text, /not read-only|unsafe_credential/);
    for (const n of ['getServerInfo', 'listPolicies']) assert.notStrictEqual((await run(x, n, {})).status, 200, n);
  } finally { x.close(); }
  const y = await setup();
  try { policyReadable = false; const r = await run(y, 'listMounts', {}); assert.notStrictEqual(r.status, 200); assert.match(r.text, /cannot read its own policy/); } finally { y.close(); }
});

test('hide-list + ACL: hidden / forbidden / missing look the same, listings skip them, counts and search only see visible secrets', async () => {
  const x = await setup(HIDE);
  try {
    const m = data(await run(x, 'listMounts', {})); assert.deepStrictEqual(m.mounts.map((a) => a.path), ['secret', 'transit']);   // hr-vault: ACL; ops-secret: hide-list; system mounts never
    assert.deepStrictEqual(data(await run(x, 'listAuthMethods', {})).auth_methods.map((a) => a.path), ['token']);
    assert.ok(!data(await run(x, 'listPolicies', {})).policies.includes('hr-payroll'));
    assert.strictEqual((await run(x, 'getPolicy', { name: 'hr-payroll' })).status, 404);
    const pr = data(await run(x, 'getPolicy', { name: 'pub-readers' })); assert.deepStrictEqual(pr.rules.map((r) => r.path), ['secret/data/pub/*', 'hr-vault/data/payroll/*']);   // hr-vault is not hidden by the list here
    const root = data(await run(x, 'listSecretPaths', { mount: 'secret' })); assert.deepStrictEqual(root.keys, ['pub/']);   // private/ and pubx/ answered deny to capabilities-self
    const pub = data(await run(x, 'listSecretPaths', { mount: 'secret', path: 'pub' })); assert.deepStrictEqual(pub.keys, ['app/']);   // hidden/ is on the hide-list
    for (const [path, st] of [['pub/hidden/note', 404], ['private/pay/salaries', 404], ['pub/nope', 404], ['pub/app/config', 200]]) assert.strictEqual((await run(x, 'getSecretMetadata', { mount: 'secret', path })).status, st, path);
    for (const mt of ['hr-vault', 'ops-secret', 'sys', 'nope']) assert.strictEqual((await run(x, 'listSecretPaths', { mount: mt })).status, 404, mt);
    assert.strictEqual((await run(x, 'listSecretPaths', { mount: 'secret', path: 'pub/hidden' })).status, 404);
    const c = data(await run(x, 'countSecrets', { mount: 'secret' })); assert.strictEqual(c.secrets, 2); assert.strictEqual(c.folders, 2);   // pub/app/config, pub/app/smtp; folders pub, pub/app
    const s = data(await run(x, 'searchSecretPaths', { mount: 'secret', query: 'note' })); assert.strictEqual(s.total, 0);
    assert.deepStrictEqual(data(await run(x, 'listTransitKeys', { mount: 'transit' })).keys, ['pub-enc']);
    assert.strictEqual((await run(x, 'getTransitKey', { mount: 'transit', name: 'hr-key' })).status, 404);
    assert.deepStrictEqual(data(await run(x, 'checkMyCapabilities', { path: 'secret/data/pub/hidden/note' })).capabilities, ['deny']);
  } finally { x.close(); }
});

test('redaction: custom metadata secrets / e-mails, no key material from transit', async () => {
  const x = await setup();
  try {
    const r = await run(x, 'getSecretMetadata', { mount: 'secret', path: 'pub/app/config' }); assert.strictEqual(r.status, 200); assert.ok(!LEAK.test(r.text), r.text);
    assert.strictEqual(data(r).custom_metadata.owner, 'team'); assert.match(JSON.stringify(data(r).custom_metadata), /REDACTED/);
    const t = await run(x, 'getTransitKey', { mount: 'transit', name: 'pub-enc' }); assert.ok(!/PUBKEY/.test(t.text)); assert.strictEqual(data(t).versions.length, 2);
  } finally { x.close(); }
});

test('validation: injection, dot segments, wildcards, bounds, unknown parameters -> 422', async () => {
  const x = await setup();
  try {
    for (const [n, a] of [['getSecretMetadata', { mount: 'secret', path: '../sys' }], ['getSecretMetadata', { mount: 'secret', path: 'pub/../x' }], ['getSecretMetadata', { mount: 'secret', path: 'pub/app?list=true' }], ['getSecretMetadata', { mount: 'secret', path: 'pub/%2e%2e/x' }], ['getSecretMetadata', { mount: 'secret', path: 'pub/*' }], ['getSecretMetadata', { mount: 'secret/../sys', path: 'x' }], ['getSecretMetadata', { mount: 'a/b', path: 'x' }], ['getSecretMetadata', { mount: 'secret' }], ['listSecretPaths', { mount: 'secret', limit: 0 }], ['listSecretPaths', { mount: 'secret', limit: 5000 }], ['searchSecretPaths', { mount: 'secret', query: 'a' }], ['getPolicy', { name: '../x' }], ['getPolicy', { name: 'a b' }], ['getTransitKey', { mount: 'transit', name: 'x/y' }], ['checkMyCapabilities', { path: 'a/../b' }], ['getServerInfo', { x: 1 }], ['listMounts', { mount: 'secret' }]]) assert.strictEqual((await run(x, n, a)).status, 422, `${n} ${JSON.stringify(a)}`);
  } finally { x.close(); }
});

test('unit: validators, config, logical path of policy paths', () => {
  assert.strictEqual(v.path('/pub//x'.replace('//', '/'), 'p'), 'pub/x');
  assert.throws(() => v.path('a//b', 'p'));
  assert.strictEqual(logicalOfPolicyPath('secret/data/pub/*'), 'secret/pub/*');
  assert.strictEqual(logicalOfPolicyPath('transit/keys/x'), 'transit/keys/x');
  const c = config({ OPENBAO_HIDDEN_PATHS: 'a/, b/c/d, e*', OPENBAO_HIDDEN_POLICIES: 'x-*,y' });
  assert.ok(c.hidePath('a/') && c.hidePath('a/z/q') && c.hidePath('b/c/d') && c.hidePath('b/c/d/e') && c.hidePath('ex') && !c.hidePath('b/c') && !c.hidePath('f/'));
  assert.ok(c.hidePolicy('x-1') && c.hidePolicy('Y') && !c.hidePolicy('z'));
});
