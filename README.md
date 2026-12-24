# OpenBao AI Connect (2.0.0)

Servio sidecar that lets an AI agent (goldnat, Claude, ChatGPT ...) **read** an [OpenBao](https://openbao.org) (Vault-compatible secrets manager, 2.x) through its HTTP API.
Free core = **19 read-only tools** (`openbao.*`): server and seal state, the token's own profile and capabilities, mounts, auth methods, policies (and which policies cover a mount), KV v2 secret **names and metadata**, search by path, counts, transit key properties, encryption key status, summary.
**Secret values are never returned.** Writing secrets, reading values, creating tokens, editing policies / mounts, transit encrypt / decrypt belong to the Pro package (user confirmation needed there).

## Security
- Inbound: OAuth 2 + PKCE and a scope check (servio-sidecar-kit 1.2.0), per-user rate limit, binds `127.0.0.1` (put a TLS reverse proxy in front).
- **The token is the boundary.** Give the sidecar a token with a read-only policy and nothing else, for example:
```
path "auth/token/lookup-self"   { capabilities = ["read"] }
path "sys/capabilities-self"    { capabilities = ["update"] }   # a harmless query
path "sys/mounts"               { capabilities = ["read"] }
path "sys/mounts/+/tune"        { capabilities = ["read"] }
path "sys/auth"                 { capabilities = ["read"] }
path "sys/policies/acl"         { capabilities = ["list"] }
path "sys/policies/acl/*"       { capabilities = ["read"] }
path "sys/key-status"           { capabilities = ["read"] }
path "secret/config"            { capabilities = ["read"] }
path "secret/metadata/"         { capabilities = ["list"] }
path "secret/metadata/pub/*"    { capabilities = ["read", "list"] }
path "transit/keys"             { capabilities = ["list"] }
path "transit/keys/*"           { capabilities = ["read"] }
```
  No `data` path: the secret values are then out of reach even of a bug. Create the token with `no_default_policy` (or keep `default`, the self-service paths of it are accepted).
- **Fail closed.** Before the first tool call and every 60 s the sidecar asks `sys/capabilities-self` for the token's own policy rules and fixed probe paths (policies, mounts, auth, token creation, per KV / transit mount the data, delete, destroy, encrypt and decrypt paths). A **write-capable or root token**, or a token whose own policy it cannot read, makes every tool answer `unsafe_credential` (503); `getMyProfile` says why.
- Upstream: GET only (listing = `GET ...?list=true`) plus the one capabilities query (POST), a fixed allow-list of path shapes, final URL re-checked, redirects refused, answers size-capped, timeouts. No tool takes a URL.
- **Isolation:** listings name only what the token may list (every child is checked with capabilities-self); hidden, forbidden and missing mounts, secrets, keys and policies all answer 404. On top, the operator hide-list: `OPENBAO_HIDDEN_PATHS` (`mount/` hides a mount, `secret/pub/hidden/` a KV prefix, `transit/hr-*` keys, `auth/userpass-ops/` an auth method) and `OPENBAO_HIDDEN_POLICIES` (names, trailing `*` = prefix). Policy rules that name a hidden path are dropped.
- Custom metadata and descriptions are redacted (secrets always, e-mails and IPs by default). Never returned: secret values, token accessors, leases, audit devices (they need sudo), leader / raft addresses, cluster name and id, identity, public keys.

## Run
```
OPENBAO_URL=http://127.0.0.1:8200 OPENBAO_TOKEN=... [OPENBAO_HIDDEN_PATHS=ops/,secret/team-x/] [OPENBAO_HIDDEN_POLICIES=hr-*] SERVIO_PUBLIC_URL=https://your-host/sidecars/openbao-ai-connect SERVIO_USERS_FILE=users.json node src/index.js
```
Listens on `127.0.0.1:3214`. `npm test` runs the unit tests against a fake OpenBao.
