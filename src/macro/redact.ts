// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * Secret redaction for macro recordings. Recordings are saved to disk and
 * shown to the model (opnsense://macros), so they must not keep passwords,
 * private keys, pre-shared keys or tokens.
 */

/** Stored in place of a secret value. */
export const REDACTED = '[REDACTED]';

/**
 * Field names that may hold secrets in OPNsense payloads and responses,
 * matched anywhere in the name and in any case: WireGuard `privkey`/`psk`,
 * Monit and SMTP `password`, HAProxy `prv_payload` (certificate import),
 * ACME and API `key`/`secret`, LDAP `bindpw`, CARP `auth_pass`, TOTP
 * `otp_seed`, OpenVPN `statickey`, SNMP `community`, camelCase `apiToken`,
 * `accessKey`, `authKey` and others. Deliberately broad (a superset of the
 * API client's log redaction): a false match only means that call cannot be
 * replayed from the recording, while a miss would store a secret.
 */
const SECRET_FIELD = /pass|pw|secret|key|token|priv|prv|pem|payload|cert|crt|psk|shared|auth|content|seed|otp|community|cookie|credential|session/i;

export function isSecretField(name: string): boolean {
  return SECRET_FIELD.test(name);
}

/**
 * Fields that only look secret, by the path of the call: without them the call
 * could never be replayed. The content of an alias is its addresses, ports or
 * names (a URL may carry a password or token, so one stays redacted); `pass` of
 * a port forward says whether its traffic is let in. A flag is never a secret.
 */
function isPlain(path: string, name: string, value: unknown): boolean {
  if (value === '0' || value === '1' || value === 0 || value === 1) return true;
  if (name === 'content' && /^\/firewall\/alias\//.test(path)) return typeof value === 'string' && !/:\/\/|@/.test(value);
  return name === 'pass' && value === 'pass' && /^\/firewall\/d_nat\//.test(path);
}

/** Deep copy of `value`, sent to or answered by `path`, with every secret field's value replaced by {@link REDACTED}. */
export function redactSecrets<T>(value: T, path = ''): T {
  if (Array.isArray(value)) return value.map(v => redactSecrets(v, path)) as unknown as T;
  if (value && typeof value === 'object') {
    const out: Record<string, any> = {};
    for (const [k, v] of Object.entries(value as Record<string, any>)) {
      const empty = v === undefined || v === null || v === '';
      out[k] = isSecretField(k) && !empty && typeof v !== 'boolean' && !isPlain(path, k, v) ? REDACTED : redactSecrets(v, path);
    }
    return out as T;
  }
  return value;
}

/** True if `value` still holds a redacted placeholder somewhere. */
export function containsRedacted(value: unknown): boolean {
  if (value === REDACTED) return true;
  if (Array.isArray(value)) return value.some(containsRedacted);
  if (value && typeof value === 'object') return Object.values(value).some(containsRedacted);
  return false;
}
