'use strict';
/**
 * OpenBao AI Connect - core (free) tools. READ ONLY: every tool has required_scope 'read'. Writing or deleting secrets, creating tokens, editing policies / mounts / auth methods, rotating keys, encrypting / decrypting and everything
 * else that changes state belong to the Pro package (separate; user confirmation there; v1's openbao.writeSecret / deleteSecret / createToken / readSecret moved there). Built against OpenBao 2.7.4 - Deep Research round; every route was called live.
 * ISOLATION (verified live): OpenBao's own ACL decides what the service token can read (a private folder, mount and policy path answer 403). The sidecar REFUSES to run with a write-capable or root token (it asks sys/capabilities-self),
 * never requests the `data` paths (secret VALUES are never returned, and the recommended policy cannot read them), filters every listed child by the token's capabilities, and applies the operator hide-list
 * (OPENBAO_HIDDEN_PATHS / OPENBAO_HIDDEN_POLICIES): hidden, forbidden and missing things all answer 404. PRIVACY: custom metadata and descriptions are free text and pass src/services/redact.js (secrets always; e-mails and IPs by default).
 * NOT offered: secret values, token accessors, leases, audit devices (sudo), leader / raft addresses, identity, raw storage, metrics, every write.
 */
const { v, bad, notFound, clip, arr, logicalOfPolicyPath, SYSTEM_MOUNTS } = require('./services/openbaoApi');

const TOP = 100;
function tools(api) {
  const T = [];
  const add = (def, handler) => T.push({
    ...def,
    annotations: { readOnlyHint: true, destructiveHint: false },
    handler: async (params) => {
      const p = params || {};
      for (const k of Object.keys(p)) if (!Object.prototype.hasOwnProperty.call(def.input_schema.properties, k) && k !== 'confirmation_id') throw bad(`unknown parameter: ${k}`);
      return handler(p);
    },
  });
  const limitOf = (p, c, def = TOP) => (p.limit === undefined || p.limit === null || p.limit === '' ? Math.min(def, c.maxEntries) : v.int(p.limit, 'limit', 1, c.maxEntries));
  const cut = (list, max) => ({ items: list.slice(0, max), truncated: list.length > max, total: list.length });
  const MOUNT = { type: 'string', minLength: 1, maxLength: 64, description: 'mount name as listMounts returns it, without the trailing slash (for example secret)' };
  const PATHP = (d) => ({ type: 'string', maxLength: 512, description: d });
  const LIM = { type: 'integer', minimum: 1, maximum: 1000, description: 'maximum rows (default 100)' };
  const isoOrNull = (x) => (typeof x === 'string' && x ? clip(x, 40) : null);

  /** visible mounts: not system, not hidden by the operator, and the token holds some capability on them (the vault's own answer) */
  async function mountList(c) {
    await api.requireReadOnly();
    const r = await api.get('/sys/mounts');
    if (r.status !== 200 || !r.json) throw bad('the token may not list mounts');
    const all = r.json.data || r.json; const rows = [];
    for (const [path, info] of Object.entries(all)) { if (!info || typeof info !== 'object' || !info.type || SYSTEM_MOUNTS.has(path) || /\/.+\/$/.test(path)) continue; if (c.hidePath(path)) continue; rows.push({ path, info }); }
    const probes = rows.flatMap((x) => [x.path, `${x.path}metadata/`, `${x.path}keys`, `${x.path}config`]);
    const caps = rows.length ? await api.capabilities(probes) : {};
    return rows.filter((x) => [x.path, `${x.path}metadata/`, `${x.path}keys`, `${x.path}config`].some((q) => arr(caps[q]).some((k) => ['read', 'list', 'create', 'update', 'delete', 'sudo'].includes(k)) && !arr(caps[q]).includes('deny')));
  }
  async function mountOf(c, name, types) {
    const list = await mountList(c);
    const m = list.find((x) => x.path === `${name}/`);
    if (!m || (types && !types.includes(m.info.type === 'generic' ? 'kv' : m.info.type))) throw notFound();
    return m;
  }
  const kvVersion = (m) => (m.info.type === 'generic' ? '1' : String((m.info.options && m.info.options.version) || '1'));
  async function needKv2(c, name) { const m = await mountOf(c, name, ['kv']); if (kvVersion(m) !== '2') throw bad('this mount is a KV version 1 store; only KV version 2 mounts are supported'); return m; }

  /** children of one KV folder the token may see: LIST via GET ?list=true, then filtered by the hide-list and by the token's own capabilities (a folder it cannot list is not named) */
  async function listChildren(c, mount, folder) {
    const r = await api.get('/:mount/metadata', { mount }, folder, { list: true });
    if (r.status !== 200 || !r.json) return null;
    const keys = arr((r.json.data || {}).keys).map(String);
    const base = folder ? `${folder}/` : '';
    const kept = keys.filter((k) => !c.hidePath(`${mount}/${base}${k}`));
    if (!kept.length) return [];
    const probe = kept.map((k) => `${mount}/metadata/${base}${k}`);
    const caps = await api.capabilities(probe);
    return kept.filter((k) => { const cs = arr(caps[`${mount}/metadata/${base}${k}`]); return !cs.includes('deny') && (k.endsWith('/') ? cs.includes('list') || cs.includes('read') : cs.includes('read')); });
  }
  /** breadth-first walk under a folder with a call budget; returns { secrets: [path], folders: [path], truncated } */
  async function walk(c, mount, start, entryCap) {
    const out = { secrets: [], folders: [], truncated: false }; const q = [start]; let calls = 0;
    while (q.length) {
      if (calls >= c.maxWalkCalls || out.secrets.length + out.folders.length >= entryCap) { out.truncated = true; break; }
      const f = q.shift(); calls += 1;
      const kids = await listChildren(c, mount, f).catch((e) => { if (e.code === 'unsafe_credential') throw e; return null; });
      if (!kids) { if (f === start) return null; continue; }
      for (const k of kids) { const full = (f ? `${f}/` : '') + k; if (k.endsWith('/')) { out.folders.push(full.replace(/\/$/, '')); q.push(full.replace(/\/$/, '')); } else out.secrets.push(full); }
    }
    return out;
  }
  const parsePolicy = (text) => {
    const rules = []; const t = String(text || '').replace(/#[^\n]*/g, '').replace(/\/\/[^\n]*/g, '');
    const re = /path\s+"([^"]+)"\s*\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}/g; let m;
    while ((m = re.exec(t))) { const cm = /capabilities\s*=\s*\[([^\]]*)\]/.exec(m[2]); rules.push({ path: m[1], capabilities: cm ? cm[1].split(',').map((s) => s.replace(/["'\s]/g, '')).filter(Boolean) : [] }); }
    return { rules, parsed_all: rules.length > 0 || !/path\s*"/.test(t) };
  };
  const policyRules = (c, text) => { const p = parsePolicy(text); return { rules: p.rules.filter((r) => !c.hidePath(logicalOfPolicyPath(r.path))).slice(0, 100), parse_warning: p.parsed_all ? undefined : 'the policy text could not be fully parsed' }; };
  const visiblePolicyNames = async (c) => {
    const r = await api.get('/sys/policies/acl', {}, '', { list: true });
    if (r.status !== 200 || !r.json) throw bad('the token may not list policies');
    return arr((r.json.data || {}).keys).map(String).filter((n) => !c.hidePolicy(n)).sort();
  };

  add({
    name: 'openbao.getServerInfo',
    description: 'Check that OpenBao answers and report whether it is initialized, sealed or standby, and its version. (Cluster name and id, addresses and server time are not returned.)',
    required_scope: 'read',
    input_schema: { type: 'object', properties: {}, required: [], additionalProperties: false },
  }, async () => {
    await api.requireReadOnly();
    const r = await api.get('/sys/health', {}, '', { standbyok: true, perfstandbyok: true, sealedcode: 200, uninitcode: 200 }, { anyStatus: true, noToken: true });
    const d = r.json || {};
    return { reachable: true, initialized: !!d.initialized, sealed: !!d.sealed, standby: !!d.standby, version: clip(d.version, 40) || null };
  });

  add({
    name: 'openbao.getSealStatus',
    description: 'Seal state of OpenBao: sealed or not, seal type, how many unseal key shares are needed and entered, and version. (Cluster name and id, build details and recovery settings are not returned.)',
    required_scope: 'read',
    input_schema: { type: 'object', properties: {}, required: [], additionalProperties: false },
  }, async () => {
    await api.requireReadOnly();
    const r = await api.get('/sys/seal-status', {}, '', {}, { anyStatus: true, noToken: true });
    const d = r.json || {};
    return { initialized: !!d.initialized, sealed: !!d.sealed, seal_type: clip(d.type, 30) || null, key_shares: d.n === undefined ? null : d.n, key_threshold: d.t === undefined ? null : d.t, unseal_progress: d.progress === undefined ? null : d.progress, version: clip(d.version, 40) || null, storage_type: clip(d.storage_type, 30) || null };
  });

  add({
    name: 'openbao.getMyProfile',
    description: "What the sidecar's OpenBao token is and what the operator allows: policy names (hidden ones omitted), TTL, whether it passed the read-only check (a write-capable or root token makes every other tool refuse), whether it could read secret values (the sidecar never asks), the answer limits and how many paths and policies the operator hid. The token itself and its accessor are never shown.",
    required_scope: 'read',
    input_schema: { type: 'object', properties: {}, required: [], additionalProperties: false },
  }, async () => {
    const c = api.cfg(); const s = await api.verify(true);
    let me = null; try { const r = await api.get('/auth/token/lookup-self'); me = r.status === 200 && r.json ? r.json.data : null; } catch (_e) { me = null; }
    return {
      read_only_check: { passed: s.read_only, reasons: s.reasons.map((x) => clip(x, 200)), can_read_secret_values: s.can_read_secret_values, note: 'the sidecar never requests secret values; a token that could read them is reported, not refused' },
      token: me ? { display_name: clip(c.redact(me.display_name), 80), policies: [...new Set([...arr(me.policies), ...arr(me.token_policies)].map(String))].filter((n) => !c.hidePolicy(n)).sort(), ttl_seconds: me.ttl === undefined ? null : me.ttl, expires: isoOrNull(me.expire_time), renewable: !!me.renewable, orphan: !!me.orphan, type: clip(me.type, 20) || undefined } : 'the token cannot look itself up',
      hidden: { paths: c.hiddenPaths.length, policies: c.hiddenPolicies.length },
      limits: { max_entries: c.maxEntries, max_walk_calls: c.maxWalkCalls, max_answer_bytes: c.maxBytes },
      redaction: { secrets: 'always redacted', emails: c.redactor.emails, ips: c.redactor.ips, custom_patterns: c.redactor.extra },
    };
  });

  add({
    name: 'openbao.checkMyCapabilities',
    description: 'Ask OpenBao what the sidecar token may do on one API path (read, list, create, update, delete, sudo, deny). Only a question: nothing is changed. Hidden paths answer deny, like a path the token has no rights on.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { path: { type: 'string', minLength: 1, maxLength: 300, description: 'API path without /v1, for example secret/metadata/pub/app/config' } }, required: ['path'], additionalProperties: false },
  }, async (p) => {
    const c = api.cfg(); await api.requireReadOnly();
    const path = v.path(p.path, 'path');
    if (c.hidePath(logicalOfPolicyPath(path)) || /^(sys\/raw|sys\/seal|auth\/token\/(accessors|lookup-accessor)|sys\/leases)/.test(path)) return { path, capabilities: ['deny'] };
    const r = await api.capabilities([path]);
    return { path, capabilities: arr(r[path]).slice(0, 10) };
  });

  add({
    name: 'openbao.listMounts',
    description: 'List the secret engines (mounts) the token may use, with type, description and KV version. System mounts and anything the token or the operator hide-list excludes are not shown.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: {}, required: [], additionalProperties: false },
  }, async () => {
    const c = api.cfg(); const rows = await mountList(c);
    return { count: rows.length, mounts: rows.map((m) => ({ path: m.path.replace(/\/$/, ''), type: m.info.type, description: clip(c.redact(m.info.description), 200) || undefined, kv_version: ['kv', 'generic'].includes(m.info.type) ? kvVersion(m) : undefined, local: !!m.info.local })).sort((a, b) => a.path.localeCompare(b.path)) };
  });

  add({
    name: 'openbao.getMount',
    description: 'Tuning of one mount: description, default and maximum lease TTL and the KV version option. (Plugin details, accessor, config internals and listing visibility are not returned.)',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { mount: MOUNT }, required: ['mount'], additionalProperties: false },
  }, async (p) => {
    const c = api.cfg(); const name = v.mount(p.mount); const m = await mountOf(c, name);
    const r = await api.get('/sys/mounts/:mount/tune', { mount: name });
    const d = (r.status === 200 && r.json && (r.json.data || r.json)) || {};
    return { path: name, type: m.info.type, description: clip(c.redact(d.description || m.info.description), 200) || undefined, default_lease_ttl_seconds: d.default_lease_ttl, max_lease_ttl_seconds: d.max_lease_ttl, kv_version: ['kv', 'generic'].includes(m.info.type) ? kvVersion(m) : undefined };
  });

  add({
    name: 'openbao.listAuthMethods',
    description: 'List the enabled auth methods: path, type, description and default / max token TTL. (Accessors and configuration are not returned; methods the operator hid are not shown.)',
    required_scope: 'read',
    input_schema: { type: 'object', properties: {}, required: [], additionalProperties: false },
  }, async () => {
    const c = api.cfg(); await api.requireReadOnly();
    const r = await api.get('/sys/auth');
    if (r.status !== 200 || !r.json) throw bad('the token may not list auth methods');
    const all = r.json.data || r.json;
    const rows = Object.entries(all).filter(([path, i]) => i && typeof i === 'object' && i.type && !c.hidePath(`auth/${path}`)).map(([path, i]) => ({ path: path.replace(/\/$/, ''), type: i.type, description: clip(c.redact(i.description), 200) || undefined, default_lease_ttl_seconds: i.config && i.config.default_lease_ttl, max_lease_ttl_seconds: i.config && i.config.max_lease_ttl })).sort((a, b) => a.path.localeCompare(b.path));
    return { count: rows.length, auth_methods: rows };
  });

  add({
    name: 'openbao.listPolicies',
    description: 'Names of the ACL policies the operator has not hidden, in pages.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { limit: LIM }, required: [], additionalProperties: false },
  }, async (p) => {
    const c = api.cfg(); await api.requireReadOnly(); const names = await visiblePolicyNames(c); const lim = limitOf(p, c); const o = cut(names, lim);
    return { count: o.items.length, total: o.total, truncated: o.truncated, policies: o.items };
  });

  add({
    name: 'openbao.getPolicy',
    description: 'One ACL policy as a list of rules (path and capabilities). Rules that name a path the operator hid are left out. Unknown or hidden policies answer not found.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { name: { type: 'string', minLength: 1, maxLength: 128, description: 'policy name as listPolicies returns it' } }, required: ['name'], additionalProperties: false },
  }, async (p) => {
    const c = api.cfg(); await api.requireReadOnly(); const name = v.name(p.name, 'name');
    if (c.hidePolicy(name)) throw notFound();
    const r = await api.get('/sys/policies/acl/:name', { name });
    if (r.status !== 200 || !r.json) throw notFound();
    const d = r.json.data || r.json; const pr = policyRules(c, d.policy);
    return { name, rule_count: pr.rules.length, rules: pr.rules, parse_warning: pr.parse_warning };
  });

  add({
    name: 'openbao.listPoliciesForMount',
    description: 'Which policies grant anything on one mount, and which rules: computed from the readable policies (hidden policies and rules on hidden paths are left out). Reads at most 40 policies.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { mount: MOUNT }, required: ['mount'], additionalProperties: false },
  }, async (p) => {
    const c = api.cfg(); const name = v.mount(p.mount); await mountOf(c, name);
    const names = await visiblePolicyNames(c); const out = []; let read = 0;
    for (const n of names.slice(0, 40)) {
      const r = await api.get('/sys/policies/acl/:name', { name: n }); read += 1;
      if (r.status !== 200 || !r.json) continue;
      const rules = policyRules(c, (r.json.data || r.json).policy).rules.filter((x) => x.path.replace(/^\/+/, '').startsWith(`${name}/`) || x.path === name);
      if (rules.length) out.push({ policy: n, rules });
    }
    return { mount: name, policies_read: read, policies_total: names.length, truncated: names.length > 40, policies: out };
  });

  add({
    name: 'openbao.getKvConfig',
    description: 'Settings of one KV version 2 mount: maximum versions kept, whether check-and-set is required and the automatic delete time. Needs the token to read the mount config.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { mount: MOUNT }, required: ['mount'], additionalProperties: false },
  }, async (p) => {
    const c = api.cfg(); const name = v.mount(p.mount); await needKv2(c, name);
    const r = await api.get('/:mount/config', { mount: name });
    if (r.status !== 200 || !r.json) throw notFound();
    const d = r.json.data || {};
    return { mount: name, max_versions: d.max_versions, cas_required: !!d.cas_required, delete_version_after: clip(d.delete_version_after, 30) };
  });

  add({
    name: 'openbao.listSecretPaths',
    description: 'List the secret NAMES (never values) in one KV version 2 folder: sub-folders end with a slash. Folders and secrets the token cannot list or the operator hid are not named. Empty path = the mount root.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { mount: MOUNT, path: PATHP('folder path inside the mount (empty = root), for example pub/app'), limit: LIM }, required: ['mount'], additionalProperties: false },
  }, async (p) => {
    const c = api.cfg(); const mount = v.mount(p.mount); await needKv2(c, mount); const path = p.path === undefined || p.path === null ? '' : v.path(p.path, 'path', true);
    if (path && c.hidePath(`${mount}/${path}/`)) throw notFound();
    const kids = await listChildren(c, mount, path);
    if (kids === null) throw notFound();
    const o = cut(kids.sort(), limitOf(p, c));
    return { mount, path, count: o.items.length, total: o.total, truncated: o.truncated, keys: o.items };
  });

  add({
    name: 'openbao.getSecretMetadata',
    description: 'Metadata of one KV version 2 secret, no values: current and oldest version, version list with created, deleted and destroyed times (last 20), settings and custom metadata (secrets inside it redacted). Unknown, forbidden and hidden secrets answer not found.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { mount: MOUNT, path: PATHP('secret path inside the mount, for example pub/app/config') }, required: ['mount', 'path'], additionalProperties: false },
  }, async (p) => {
    const c = api.cfg(); const mount = v.mount(p.mount); await needKv2(c, mount); const path = v.path(p.path, 'path');
    if (c.hidePath(`${mount}/${path}`)) throw notFound();
    const r = await api.get('/:mount/metadata', { mount }, path);
    if (r.status !== 200 || !r.json || !r.json.data) throw notFound();
    const d = r.json.data;
    const versions = Object.entries(d.versions || {}).map(([n, x]) => ({ version: Number(n), created_time: isoOrNull(x.created_time), deletion_time: isoOrNull(x.deletion_time), destroyed: !!x.destroyed })).sort((a, b) => a.version - b.version);
    const cm = {}; for (const [k, val] of Object.entries(d.custom_metadata && typeof d.custom_metadata === 'object' ? d.custom_metadata : {}).slice(0, 20)) { const kv = c.redact(`${String(k)}=${String(val)}`); cm[clip(k, 60)] = clip(kv.slice(String(k).length + 1), 200); }
    return { mount, path, current_version: d.current_version, oldest_version: d.oldest_version, version_count: versions.length, created_time: isoOrNull(d.created_time), updated_time: isoOrNull(d.updated_time), max_versions: d.max_versions, cas_required: !!d.cas_required, delete_version_after: clip(d.delete_version_after, 30), versions: versions.slice(-20), custom_metadata: cm };
  });

  add({
    name: 'openbao.searchSecretPaths',
    description: 'Find secrets whose PATH contains some text (plain text, case-insensitive, at least 2 characters) in one KV version 2 mount, walking the folders the token can list (bounded). Searches names only, never values or metadata.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { mount: MOUNT, query: { type: 'string', minLength: 2, maxLength: 100, description: 'text to look for in the path' }, path: PATHP('start folder (default: the mount root)'), limit: LIM }, required: ['mount', 'query'], additionalProperties: false },
  }, async (p) => {
    const c = api.cfg(); const mount = v.mount(p.mount); await needKv2(c, mount); const q = v.text(p.query, 'query', 2, 100).toLowerCase(); const start = p.path === undefined || p.path === null ? '' : v.path(p.path, 'path', true);
    if (start && c.hidePath(`${mount}/${start}/`)) throw notFound();
    const w = await walk(c, mount, start, 5000); if (!w) throw notFound();
    const hits = w.secrets.filter((s) => s.toLowerCase().includes(q)).sort(); const o = cut(hits, limitOf(p, c));
    return { mount, query: q, count: o.items.length, total: o.total, truncated: o.truncated || w.truncated, secrets: o.items };
  });

  add({
    name: 'openbao.countSecrets',
    description: 'Count the secrets and folders under one KV version 2 path (default the mount root) that the token can list, walking the tree with a bound. Counts only what is visible: hidden and forbidden folders are not counted.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { mount: MOUNT, path: PATHP('start folder (default: the mount root)') }, required: ['mount'], additionalProperties: false },
  }, async (p) => {
    const c = api.cfg(); const mount = v.mount(p.mount); await needKv2(c, mount); const start = p.path === undefined || p.path === null ? '' : v.path(p.path, 'path', true);
    if (start && c.hidePath(`${mount}/${start}/`)) throw notFound();
    const w = await walk(c, mount, start, 5000); if (!w) throw notFound();
    return { mount, path: start, secrets: w.secrets.length, folders: w.folders.length, complete: !w.truncated };
  });

  add({
    name: 'openbao.listTransitKeys',
    description: 'Names of the transit encryption keys in one transit mount that the token can list (hidden keys are not shown). Key material is never returned.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { mount: MOUNT, limit: LIM }, required: ['mount'], additionalProperties: false },
  }, async (p) => {
    const c = api.cfg(); const mount = v.mount(p.mount); await mountOf(c, mount, ['transit']);
    const r = await api.get('/:mount/keys', { mount }, '', { list: true });
    if (r.status !== 200 || !r.json) throw notFound();
    let keys = arr((r.json.data || {}).keys).map(String).filter((k) => !c.hidePath(`${mount}/${k}`));
    if (keys.length) { const caps = await api.capabilities(keys.map((k) => `${mount}/keys/${k}`)); keys = keys.filter((k) => { const cs = arr(caps[`${mount}/keys/${k}`]); return cs.includes('read') && !cs.includes('deny'); }); }
    const o = cut(keys.sort(), limitOf(p, c));
    return { mount, count: o.items.length, total: o.total, truncated: o.truncated, keys: o.items };
  });

  add({
    name: 'openbao.getTransitKey',
    description: 'Properties of one transit key: type, latest version, minimum encryption and decryption versions, whether deletion or export is allowed, and the creation time of each version. No key material and no public keys.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { mount: MOUNT, name: { type: 'string', minLength: 1, maxLength: 128, description: 'key name as listTransitKeys returns it' } }, required: ['mount', 'name'], additionalProperties: false },
  }, async (p) => {
    const c = api.cfg(); const mount = v.mount(p.mount); const name = v.name(p.name, 'name'); await mountOf(c, mount, ['transit']);
    if (c.hidePath(`${mount}/${name}`)) throw notFound();
    const r = await api.get('/:mount/keys/:name', { mount, name });
    if (r.status !== 200 || !r.json || !r.json.data) throw notFound();
    const d = r.json.data; const keys = d.keys && typeof d.keys === 'object' ? d.keys : {};
    const ct = (x) => (x && typeof x === 'object' ? x.creation_time : typeof x === 'number' ? new Date(x * 1000).toISOString() : undefined);
    return { mount, name, type: clip(d.type, 40), latest_version: d.latest_version, min_encryption_version: d.min_encryption_version, min_decryption_version: d.min_decryption_version, deletion_allowed: !!d.deletion_allowed, exportable: !!d.exportable, supports_encryption: !!d.supports_encryption, supports_decryption: !!d.supports_decryption, supports_signing: !!d.supports_signing, versions: Object.keys(keys).map(Number).sort((a, b) => a - b).slice(-20).map((n) => ({ version: n, created: isoOrNull(ct(keys[String(n)])) })) };
  });

  add({
    name: 'openbao.getEncryptionKeyStatus',
    description: 'The active barrier encryption key: its term (how many times it was rotated + 1), when it was installed and how many encryptions it has done. No key material.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: {}, required: [], additionalProperties: false },
  }, async () => {
    await api.requireReadOnly();
    const r = await api.get('/sys/key-status');
    if (r.status !== 200 || !r.json) throw bad('the token may not read the key status');
    const d = r.json.data || r.json;
    return { term: d.term, install_time: isoOrNull(d.install_time), encryptions: d.encryptions };
  });

  add({
    name: 'openbao.getInstanceSummary',
    description: 'One-call overview: version and seal state, the number of visible mounts by type, auth methods and policies, and the number of KV mounts. Counts only what the token and the operator hide-list allow.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: {}, required: [], additionalProperties: false },
  }, async () => {
    const c = api.cfg(); await api.requireReadOnly();
    const h = await api.get('/sys/health', {}, '', { standbyok: true, perfstandbyok: true, sealedcode: 200, uninitcode: 200 }, { anyStatus: true, noToken: true });
    const mounts = await mountList(c); const types = {}; for (const m of mounts) types[m.info.type] = (types[m.info.type] || 0) + 1;
    const am = await api.get('/sys/auth'); const auth = am.status === 200 && am.json ? Object.entries(am.json.data || am.json).filter(([path, i]) => i && i.type && !c.hidePath(`auth/${path}`)).length : null;
    const pol = (await visiblePolicyNames(c).catch(() => null));
    const d = h.json || {};
    return { version: clip(d.version, 40) || null, initialized: !!d.initialized, sealed: !!d.sealed, standby: !!d.standby, mounts: { total: mounts.length, by_type: types }, kv_mounts: mounts.filter((m) => ['kv', 'generic'].includes(m.info.type)).length, auth_methods: auth, policies: pol ? pol.length : null };
  });

  return T;
}

module.exports = { tools };
