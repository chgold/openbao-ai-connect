'use strict';
/**
 * OpenBao AI Connect - Servio sidecar for OpenBao (Vault-compatible secrets manager, single Go binary), over its HTTP API (v1).
 *
 * 2.0.0 is a rewrite (Deep Research round, 2026-12-24). 1.x had no inbound auth (anyone who reached the port could use the ONE token: read, write and delete secrets, create child tokens), listened on 0.0.0.0, returned raw
 * OpenBao answers (secret values included) and kept readSecret / writeSecret / deleteSecret / createToken in the free package. Now:
 *   - inbound: OAuth 2 + PKCE, scope check, per-user rate limit, 127.0.0.1 bind (servio-sidecar-kit 1.2.0, vendored in src/lib);
 *   - upstream: src/services/openbaoApi.js - GET only (plus one capabilities query), fixed path allow-list, final URL re-checked, timeouts, size caps, the token in memory only, refuses a write-capable or root token (fail closed),
 *     capability-filtered listings, operator hide-list, redaction;
 *   - core = 19 READ tools (src/tools.js), none returns a secret VALUE. Writes, secret reads, token creation, policy / mount edits, transit use: Pro. No tool takes a URL, so there is nothing to fetch from an agent-supplied address.
 * Run: OPENBAO_URL=... OPENBAO_TOKEN=... [OPENBAO_HIDDEN_PATHS=a/,b/c/] [OPENBAO_HIDDEN_POLICIES=hr-*] SERVIO_PUBLIC_URL=https://... SERVIO_USERS_FILE=... node src/index.js   (listens on 127.0.0.1:${PORT:-3214})
 */
const express = require('express');
const { createServio, listen } = require('./lib/servio-sidecar-kit');
const { createClient } = require('./services/openbaoApi');
const { tools } = require('./tools');

const PORT = 3214;

function createApp(opts = {}) {
  const api = opts.api || createClient(opts.upstreamEnv || process.env);
  const servio = createServio({
    slug: 'openbao-ai-connect',
    name: 'OpenBao AI Connect',
    version: require('../package.json').version,
    description: 'OpenBao secrets manager (mounts, policies, auth methods, KV secret names and metadata, transit keys, seal state) as read-only Servio tools - secret values are never returned',
    tools: tools(api),
    port: PORT,
    env: opts.env,
    dataDir: opts.dataDir,
    users: opts.users,
    clients: opts.clients,
    execute: async (tool, params) => tool.handler(params || {}),
  });
  return servio.mount(express(), express);
}

if (require.main === module) {
  listen(createApp(), { port: Number(process.env.PORT || PORT), label: 'OpenBao AI Connect' });
}

module.exports = { createApp };
