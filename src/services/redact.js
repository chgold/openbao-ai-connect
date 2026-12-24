'use strict';
/**
 * Redaction of returned log text. Log lines are raw content: they carry tokens, passwords, keys, e-mail addresses and IPs. Nothing here makes a line safe, it removes the patterns people most often leak.
 * Secrets are ALWAYS redacted (not switchable). E-mail addresses and IP addresses are redacted by default (LOKI_REDACT_EMAILS=0 / LOKI_REDACT_IPS=0 switch them off); the operator can add own regular
 * expressions (LOKI_REDACT_PATTERNS = JSON array of strings). The line is redacted BEFORE it is shortened, so a secret is never cut in half and left readable.
 */
const R = '[REDACTED]';
const KEYS = '(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth(?:orization)?|cookie|set-cookie|credentials?|session(?:[_-]?id)?|signature|x-api-key|x-auth-token|bearer)';
const SECRET_RULES = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, `[REDACTED PRIVATE KEY]`],
  [/\b(Bearer|Basic|Digest|Token|Negotiate)\s+[A-Za-z0-9._~+\/=:-]{6,}/gi, `$1 ${R}`],
  [/\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*/g, R],
  [/\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[A-Z0-9]{16}\b/g, R],
  [/\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8,}\b/g, R],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, R],
  [/\bglpat-[A-Za-z0-9_-]{16,}\b/g, R],
  [/\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g, R],
  [/\bAIza[0-9A-Za-z_-]{30,}\b/g, R],
  [/\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g, R],
  [/(:\/\/)[^\/\s:@"']+:[^\/\s@"']+@/g, `$1${R}@`], // user:password@ in a URL
  [new RegExp(`(["']?\\b[A-Za-z0-9_.-]*${KEYS}[A-Za-z0-9_.-]*["']?\\s*[:=]\\s*)(?:\\[REDACTED[^\\]]*\\]|"(?:[^"\\\\]|\\\\.)*"|'[^']*'|[^\\s,;&"'}\\]]+)`, 'gi'), `$1${R}`], // key=value, key: value, "key": "value" (also AWS secret=...)
  [/([?&](?:access_)?token=)[^&\s"']+/gi, `$1${R}`],
];
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g;
const IPV4 = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const H4 = '[A-Fa-f0-9]{1,4}';
const IPV6 = new RegExp(`(?<![\\w:])(?:(?:${H4}:){7}${H4}|(?:${H4}:){1,7}:(?:${H4}(?::${H4}){0,6})?|::(?:${H4}(?::${H4}){0,6})?)(?![\\w:])`, 'g'); // full or :: compressed (a clock time 12:30:45 has no ::)
const MAX_INPUT = 20000;

function makeRedactor(opt = {}) {
  const emails = opt.emails !== false; const ips = opt.ips !== false; const extra = [];
  for (const p of opt.patterns || []) { try { if (typeof p === 'string' && p.length > 0 && p.length <= 200) extra.push(new RegExp(p, 'g')); } catch (_e) { /* a bad operator pattern is ignored */ } }
  const redact = (text) => {
    let s = String(text === undefined || text === null ? '' : text); if (s.length > MAX_INPUT) s = s.slice(0, MAX_INPUT);
    for (const [re, to] of SECRET_RULES) s = s.replace(re, to);
    if (emails) s = s.replace(EMAIL, '[email]');
    if (ips) s = s.replace(IPV4, '[ip]').replace(IPV6, '[ip]');
    for (const re of extra) s = s.replace(re, R);
    return s;
  };
  return { redact, emails, ips, extra: extra.length };
}

module.exports = { makeRedactor, SECRET_RULES };
