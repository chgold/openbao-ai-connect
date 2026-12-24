'use strict';
/**
 * OpenBao upstream client (OpenBao 2.x / HashiCorp Vault compatible HTTP API, /v1). ONE token (X-Vault-Token), chosen by the operator and never by a caller.
 * Isolation is OpenBao's own ACL system: the sidecar must run with a READ-ONLY token (policy: read / list on metadata paths and a few sys read paths; NO `data` paths, so secret VALUES are out of its reach).
 * It REFUSES to work (fail closed) when the token is write-capable or root: before the first tool call, and again every 60 s, it asks OpenBao's own `sys/capabilities-self` (a harmless query, POST) for the token's capabilities on
 * probe paths that only a writer could change (policies, mounts, auth, token creation, and per KV / transit mount the data, metadata, delete, destroy, encrypt and decrypt paths). Any create / update / delete / sudo / patch = refused.
 * An operator hide-list on top (OPENBAO_HIDDEN_PATHS / OPENBAO_HIDDEN_POLICIES) is a second layer for the day the token is broader than it should be. Children of a listing are also filtered by capabilities-self (a folder the token cannot
 * list is not named: same answer as the vault gives its own token).
 *
 * ENV (operator only, never taken from a tool call):
 *   OPENBAO_URL                  base URL, e.g. http://127.0.0.1:8200 (http or https; no credentials in the URL)
 *   OPENBAO_TOKEN                the read-only token (memory only; sent only to OPENBAO_URL; never returned, logged or put into an error message)
 *   OPENBAO_HIDDEN_PATHS         comma separated logical paths that are invisible: `mount/` hides a whole mount, `secret/pub/hidden/` a KV prefix, `transit/hr-*` transit keys, `auth/userpass-ops/` an auth method
 *   OPENBAO_HIDDEN_POLICIES      comma separated policy names (a trailing * = prefix) that are invisible
 *   OPENBAO_MAX_ENTRIES (200) - OPENBAO_MAX_BYTES (200000) - OPENBAO_MAX_WALK_CALLS (150) - OPENBAO_TIMEOUT_SECONDS (15)
 *   OPENBAO_REDACT_EMAILS (1) - OPENBAO_REDACT_IPS (1) - OPENBAO_REDACT_PATTERNS (JSON array of regular expressions)
 *
 * Sends GET only (listing = GET ...?list=true), to a fixed allow-list of 13 read path shapes, plus ONE query POST (sys/capabilities-self). Never /secret/data (values), /sys/audit (needs sudo), /sys/leader or /sys/host-info (addresses),
 * /auth/token/accessors or /sys/leases (credentials), /sys/raw, /sys/config, /sys/seal /sys/step-down /sys/rotate (state changes), /identity, /transit encrypt / decrypt / sign / export. Paths are built from typed segments, the final URL is
 * re-parsed and refused unless its path is byte-identical; redirects are never followed; answers are capped in bytes; timeouts everywhere.
 */
const fetch = require('node-fetch');
const { makeRedactor } = require('./redact');

const MAX_BYTES = 6 * 1024 * 1024;
const fail = (message, code, statusCode) => Object.assign(new Error(message), { code, statusCode });
const bad = (m) => fail(m, 'validation_error', 422);
const notFound = () => fail('Not found', 'not_found', 404);

const v = {
  mount(val, k = 'mount') { if (typeof val !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(val)) throw bad(`${k} must be a mount name of 1 to 64 characters (letters, digits, dot, dash, underscore; no slash)`); return val; },
  name(val, k) { if (typeof val !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$/.test(val)) throw bad(`${k} must be a name of 1 to 128 characters (letters, digits, dot, dash, underscore, at, colon)`); return val; },
  int(val, k, min, max) { const n = typeof val === 'string' && /^-?\d{1,9}$/.test(val) ? Number(val) : val; if (!Number.isInteger(n) || n < min || n > max) throw bad(`${k} must be an integer ${min}..${max}`); return n; },
  text(val, k, min, max) { if (typeof val !== 'string' || val.length < min || val.length > max) throw bad(`${k} must be a string of ${min} to ${max} characters`); if (/[\x00-\x1f\x7f]/.test(val)) throw bad(`${k} contains control characters`); return val; }, // eslint-disable-line no-control-regex
  /** a KV path or prefix: 0..512 characters, no control characters, no dot segments, at most 20 levels; leading slashes are stripped, one trailing slash is allowed for a prefix */
  path(val, k, allowEmpty) {
    if (typeof val !== 'string' || val.length > 512) throw bad(`${k} must be a string of at most 512 characters`);
    if (/[\x00-\x1f\x7f\\?#%*]/.test(val)) throw bad(`${k} contains characters that are not allowed`); // eslint-disable-line no-control-regex
    const t = val.replace(/^\/+/, '').replace(/\/+$/, '');
    if (!allowEmpty && t.length === 0) throw bad(`${k} is required`);
    if (t.length === 0) return '';
    const parts = t.split('/'); if (parts.length > 20 || parts.some((p) => p === '..' || p === '.' || p === '')) throw bad(`${k} may not contain dot segments, empty segments or more than 20 levels`);
    return t;
  },
};

/** the ONLY path shapes this client can call (GET, plus the one capabilities query POST) */
const ALLOWED = new Set(['/sys/health', '/sys/seal-status', '/auth/token/lookup-self', '/sys/mounts', '/sys/mounts/:mount/tune', '/sys/auth', '/sys/policies/acl', '/sys/policies/acl/:name', '/sys/key-status', '/:mount/config', '/:mount/metadata', '/:mount/keys', '/:mount/keys/:name', 'POST /sys/capabilities-self']);
const csv = (x) => String(x || '').split(',').map((s) => s.trim()).filter(Boolean);
const num = (x, def, min, max) => { const n = Number(x); return Number.isFinite(n) && n >= min && n <= max ? n : def; };
const flag = (x, def) => (x === undefined || x === '' ? def : !/^(0|false|no|off)$/i.test(String(x)));
const nameMatcher = (list) => { const exact = new Set(); const pre = []; for (const x of list) { const l = x.toLowerCase(); if (l.endsWith('*')) pre.push(l.slice(0, -1)); else exact.add(l); } return (n) => { const l = String(n === undefined || n === null ? '' : n).toLowerCase(); return exact.has(l) || pre.some((p) => l.startsWith(p)); }; };
/** logical path matcher: `a/b/` = prefix, `a/b*` = prefix, `a/b` = that path and everything below it */
const pathMatcher = (list) => { const L = list.map((x) => x.toLowerCase().replace(/^\/+/, '')).filter(Boolean); return (logical) => { const l = String(logical || '').toLowerCase().replace(/^\/+/, ''); return L.some((p) => (p.endsWith('*') ? l.startsWith(p.slice(0, -1)) : p.endsWith('/') ? l.startsWith(p) || l + '/' === p : l === p || l.startsWith(p + '/'))); }; };
const KV2_VERBS = new Set(['data', 'metadata', 'delete', 'destroy', 'undelete', 'subkeys']);
/** policy path (secret/data/pub/x) -> logical path (secret/pub/x) for the hide-list */
const logicalOfPolicyPath = (p) => { const parts = String(p).replace(/^\/+/, '').split('/'); if (parts.length >= 2 && KV2_VERBS.has(parts[1])) parts.splice(1, 1); return parts.join('/'); };

function config(env) {
  let patterns = []; try { const p = JSON.parse(env.OPENBAO_REDACT_PATTERNS || '[]'); if (Array.isArray(p)) patterns = p.slice(0, 20); } catch (_e) { patterns = []; }
  const red = makeRedactor({ emails: flag(env.OPENBAO_REDACT_EMAILS, true), ips: flag(env.OPENBAO_REDACT_IPS, true), patterns });
  const hp = csv(env.OPENBAO_HIDDEN_PATHS); const hpol = csv(env.OPENBAO_HIDDEN_POLICIES);
  return {
    base: String(env.OPENBAO_URL || '').replace(/\/+$/, ''), token: env.OPENBAO_TOKEN || '',
    hiddenPaths: hp, hiddenPolicies: hpol, hidePath: pathMatcher(hp), hidePolicy: nameMatcher(hpol),
    maxEntries: num(env.OPENBAO_MAX_ENTRIES, 200, 1, 1000), maxBytes: num(env.OPENBAO_MAX_BYTES, 200000, 1000, 2000000), maxWalkCalls: num(env.OPENBAO_MAX_WALK_CALLS, 150, 5, 1000), timeoutSec: num(env.OPENBAO_TIMEOUT_SECONDS, 15, 1, 60),
    redactor: red, redact: red.redact,
  };
}
const clip = (s, n) => { const t = String(s === undefined || s === null ? '' : s); return t.length > n ? t.slice(0, n) + '...' : t; };
const arr = (x) => (Array.isArray(x) ? x : []);
const WRITE_CAPS = new Set(['create', 'update', 'delete', 'sudo', 'patch']);
const SYSTEM_MOUNTS = new Set(['sys/', 'identity/', 'cubbyhole/']);
/** self-service paths of the built-in `default` policy: they change nothing but the token itself or its own private store */
const SELF_OK = /^(?:sys\/capabilities(?:-self|-accessor)?$|auth\/token\/(?:lookup-self|renew-self|revoke-self)$|sys\/renew(?:\/|$)|sys\/leases\/(?:lookup|renew)(?:\/|$)|sys\/wrapping\/|sys\/tools\/|cubbyhole(?:\/|$)|identity\/oidc\/(?:token|introspect|provider)|sys\/internal\/ui\/|sys\/control-group\/)/;

function createClient(env = process.env) {
  const cfg = () => config(env);
  /** one request. apiPath is an allow-listed shape, segs = typed values for :mount / :name, tail = extra typed path (KV path), query = {k: v}. 404 is returned as {status:404}; every other failure is thrown with a clean message. */
  async function req(method, apiPath, seg = {}, tail = '', query = {}, body = undefined, opt = {}) {
    const shape = method === 'POST' ? `POST ${apiPath}` : apiPath;
    if (!ALLOWED.has(shape)) throw fail('internal: path is not on the allow-list', 'internal_error', 500);
    const c = cfg();
    if (!c.base) throw fail('OPENBAO_URL is not configured', 'config_error', 500);
    let baseUrl; try { baseUrl = new URL(c.base); } catch (_e) { throw fail('OPENBAO_URL is not a valid URL', 'config_error', 500); }
    if (!/^https?:$/.test(baseUrl.protocol) || baseUrl.username || baseUrl.password || baseUrl.search || baseUrl.hash) throw fail('OPENBAO_URL must be a plain http(s) URL without credentials', 'config_error', 500);
    let p = apiPath.replace(':mount', seg.mount === undefined ? '' : encodeURIComponent(seg.mount)).replace(':name', seg.name === undefined ? '' : encodeURIComponent(seg.name));
    if (tail) p += '/' + tail.split('/').map(encodeURIComponent).join('/');
    const tailPath = '/v1' + p;
    const expected = baseUrl.pathname.replace(/\/+$/, '') + tailPath;
    const qs = new URLSearchParams(); for (const [k, val] of Object.entries(query || {})) { if (val === undefined || val === null || val === false) continue; qs.append(k, val === true ? 'true' : String(val)); }
    const url = `${c.base}${tailPath}${qs.toString() ? `?${qs}` : ''}`;
    const parsed = new URL(url);
    if (parsed.pathname !== expected || parsed.origin !== baseUrl.origin) throw bad('refused: the request path would leave the intended API endpoint');
    const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), c.timeoutSec * 1000);
    const headers = { Accept: 'application/json' }; if (c.token && !opt.noToken) headers['X-Vault-Token'] = c.token;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    let res;
    try { res = await fetch(url, { method, redirect: 'manual', signal: ctl.signal, headers, body: body === undefined ? undefined : JSON.stringify(body) }); } catch (e) { clearTimeout(timer); throw fail(`OpenBao is not reachable: ${e.name === 'AbortError' ? 'timeout' : 'connection failed'}`, 'upstream_unreachable', 502); }
    try {
      if ([301, 302, 303, 307, 308].includes(res.status)) throw fail(`OpenBao answered a redirect (${res.status})`, 'openbao_error', 502);
      const chunks = []; let n = 0; let over = false;
      await new Promise((resolve, reject) => {
        res.body.on('data', (d) => { if (over) return; if (n + d.length > MAX_BYTES) { over = true; res.body.destroy(); reject(fail(`OpenBao answer is larger than ${MAX_BYTES} bytes`, 'too_large', 413)); return; } n += d.length; chunks.push(d); });
        res.body.on('end', resolve); res.body.on('close', resolve); res.body.on('error', (e) => (over ? resolve() : reject(e)));
      });
      const text = Buffer.concat(chunks).toString('utf8');
      let json = null; try { json = text ? JSON.parse(text) : null; } catch (_e) { json = null; }
      if (opt.anyStatus && json && typeof json === 'object') return { status: res.status, json };   // sys/health answers its state in the HTTP status
      if (res.status === 404) return { status: 404, json: null };
      if (res.status === 403) return { status: 403, json: null };
      if (res.status === 401) throw fail('OpenBao refused the service account token (401)', 'upstream_auth_error', 502);
      if (res.status === 429) throw fail('OpenBao is rate limiting this client (429)', 'upstream_rate_limited', 429);
      if (res.status === 400) throw bad('OpenBao refused the request (bad parameters)');
      if (res.status === 503) throw fail('OpenBao is sealed or unavailable (503)', 'openbao_sealed', 503);
      if (res.status === 504 || res.status === 408) throw fail('OpenBao took too long (timeout)', 'query_timeout', 504);
      if (!res.ok) throw fail(`OpenBao answered HTTP ${res.status}`, 'openbao_error', 502);
      if (json === null) throw fail(`OpenBao answered HTTP ${res.status} with a non-JSON body`, 'openbao_error', 502);
      return { status: res.status, json };
    } catch (e) { if (e.code) throw e; throw fail('OpenBao answer could not be read', 'openbao_error', 502); } finally { clearTimeout(timer); }
  }
  const get = (apiPath, seg, tail, query, opt) => req('GET', apiPath, seg, tail, query, undefined, opt);
  /** capabilities of the sidecar token for logical API paths (sys/capabilities-self is a query: nothing changes) -> { path: [caps] } */
  async function capabilities(paths) {
    const out = {};
    for (let i = 0; i < paths.length; i += 100) {
      const chunk = paths.slice(i, i + 100);
      const r = await req('POST', '/sys/capabilities-self', {}, '', {}, { paths: chunk });
      if (r.status !== 200 || !r.json) throw fail('OpenBao did not answer the capabilities query (the token may not use sys/capabilities-self)', 'unsafe_credential', 503);
      const d = r.json.data || r.json;
      for (const p of chunk) out[p] = arr(d[p]).map(String);
    }
    return out;
  }

  // ---- read-only guarantee (fail closed) ----
  let safe = { at: 0, result: null, pending: null };
  async function verify(force) {
    if (!force && safe.result && Date.now() - safe.at < 60000) return safe.result;
    if (safe.pending) return safe.pending;
    safe.pending = (async () => {
      const res = { read_only: false, reasons: [], can_read_secret_values: false, policies: [] };
      try {
        const me = await get('/auth/token/lookup-self');
        if (me.status !== 200 || !me.json || !me.json.data) { res.reasons.push('the token cannot look itself up'); }
        else {
          const d = me.json.data; res.policies = [...new Set([...arr(d.policies), ...arr(d.token_policies), ...arr(d.identity_policies)].map(String))];
          if (res.policies.includes('root')) res.reasons.push('the token has the root policy');
        }
        const m = await get('/sys/mounts');
        const mounts = m.status === 200 && m.json ? (m.json.data || m.json) : {};
        const probe = ['sys/policies/acl/qa-probe', 'sys/mounts/qa-probe', 'sys/auth/qa-probe', 'auth/token/create', 'auth/token/create-orphan', 'sys/seal', 'sys/rotate', 'sys/revoke-prefix/qa-probe', 'sys/leases/revoke/qa-probe', 'sys/raw/qa-probe', 'sys/audit/qa-probe'];
        const valuePaths = [];
        for (const [path, info] of Object.entries(mounts)) {
          if (!info || typeof info !== 'object' || !info.type || SYSTEM_MOUNTS.has(path)) continue;
          const mt = path.replace(/\/$/, '');
          if (info.type === 'kv' || info.type === 'generic') { for (const s2 of ['data', 'metadata', 'delete', 'destroy', 'undelete']) probe.push(`${mt}/${s2}/qa-probe`); valuePaths.push(`${mt}/data/qa-probe`); probe.push(`${mt}/config`); }
          else if (info.type === 'transit') { for (const s2 of ['keys', 'encrypt', 'decrypt', 'sign', 'rewrap', 'hmac', 'random']) probe.push(`${mt}/${s2}/qa-probe`); }
          else probe.push(`${mt}/qa-probe`);
        }
        // the token's own policies: every rule path becomes a probe path (a writer on one prefix is found even when the root probes above are denied); a policy that cannot be read cannot be verified = refused
        const ruleProbes = [];
        for (const pn of res.policies.filter((x) => x !== 'root')) {
          const pr = await get('/sys/policies/acl/:name', { name: pn });
          if (pr.status !== 200 || !pr.json) { res.reasons.push(`the token cannot read its own policy ${clip(pn, 60)}, so it cannot be verified (grant read on sys/policies/acl/${clip(pn, 60)})`); continue; }
          const re = /path\s+"([^"]+)"/g; let mm; const txt = String((pr.json.data || pr.json).policy || '');
          while ((mm = re.exec(txt))) { const rp = mm[1].replace(/^\/+/, '').replace(/[*+]/g, 'qa-probe'); if (rp && !SELF_OK.test(rp)) { ruleProbes.push(rp); if (/\/data\//.test(rp) || /^(?:[^/]+\/)data\//.test(rp)) valuePaths.push(rp); } }
        }
        const allProbe = [...new Set([...probe, ...valuePaths, ...ruleProbes])].slice(0, 400);
        const caps = await capabilities(allProbe);
        const writable = Object.entries(caps).filter(([p, cs]) => !SELF_OK.test(p) && cs.some((x) => WRITE_CAPS.has(x)) && !cs.includes('deny')).map(([p]) => p);
        if (writable.length) res.reasons.push(`the token can change things (${writable.length} probe path(s), e.g. ${writable.slice(0, 3).join(', ')})`);
        res.can_read_secret_values = valuePaths.some((p) => (caps[p] || []).includes('read') && !(caps[p] || []).includes('deny'));
        res.read_only = res.reasons.length === 0;
      } catch (e) { res.reasons.push(e.code === 'unsafe_credential' ? e.message : `the read-only check could not be completed (${e.code || 'error'})`); res.read_only = false; }
      safe = { at: Date.now(), result: res, pending: null };
      return res;
    })();
    return safe.pending;
  }
  async function requireReadOnly() { const r = await verify(false); if (!r.read_only) throw fail(`Refused: the OpenBao token is not read-only (${r.reasons.join('; ')}). Give the sidecar a token with a read-only policy (see README).`, 'unsafe_credential', 503); return r; }
  return { cfg, get, capabilities, verify, requireReadOnly, redact: (t) => cfg().redact(t) };
}

module.exports = { createClient, v, fail, bad, notFound, clip, arr, ALLOWED, config, logicalOfPolicyPath, SYSTEM_MOUNTS };
