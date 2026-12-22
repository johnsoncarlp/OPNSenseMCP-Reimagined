// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * Secrets taken out of what a tool returns or a macro records (#238). Some
 * OPNsense privileges a user needs for reading also return secrets on a plain
 * GET (WireGuard private keys and PSKs, certificate keys, passwords of URL
 * table aliases, Monit and HAProxy, the Kea DDNS secret). This server never
 * passes them on: not to the model, not to a log, not to a saved macro.
 *
 * Matched on the field name only, so a field that merely mentions a key
 * (pubkey, keyid, key_type) stays. An empty value stays empty, so "is a
 * password set" can still be read.
 */
export const SECRET_FIELD = /(^|[_-])(priv(ate)?[_-]?key|prv|psk|pre[_-]?shared[_-]?key|presharedkey|pass(word|wd|phrase)?|secret|api[_-]?key|apikey|api[_-]?secret|token|tsig[_-]?key|auth[_-]?pass|community|bindpw|seed)$/i;

/** Whether a field holds a secret, also in camelCase (clientSecret, sshPassword, authToken). */
export function isSecretField(name: string): boolean {
  // A bare "pass" is the firewall action (pass/block/reject), not a password; smtp_pass still counts.
  if (name.toLowerCase() === 'pass') return false;
  return SECRET_FIELD.test(name) || SECRET_FIELD.test(name.replace(/([a-z0-9])([A-Z])/g, '$1_$2'));
}

export const REDACTED = '[redacted]';

/** A copy of a value with every secret field's value replaced. */
export function scrubSecrets<T>(value: T): T {
  if (Array.isArray(value)) return value.map(scrubSecrets) as T;
  if (value === null || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) => [
    k,
    isSecretField(k) && v !== null && typeof v !== 'object' && v !== '' ? REDACTED : scrubSecrets(v),
  ])) as T;
}

/**
 * The same for text a tool returns: JSON as a whole, and "field": "value"
 * pairs inside other text.
 */
export function scrubSecretsInText(text: string): string {
  const trimmed = text.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      const pretty = JSON.stringify(parsed, null, 2) === trimmed;
      const scrubbed = scrubSecrets(parsed);
      return pretty ? JSON.stringify(scrubbed, null, 2) : JSON.stringify(scrubbed);
    } catch { /* not JSON as a whole: fall through */ }
  }
  return text.replace(/"([^"\\]{1,64})"(\s*:\s*)"((?:[^"\\]|\\.)+)"/g, (all, key: string, colon: string) =>
    isSecretField(key) ? `"${key}"${colon}"${REDACTED}"` : all);
}
