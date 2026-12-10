// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * SSH host key verification for SSHExecutor.
 *
 * The firewall's host key is accepted when:
 * 1. it matches a fingerprint pinned in OPNSENSE_SSH_HOST_KEY, or, with no pin,
 * 2. it matches an entry for the host in the known_hosts file
 *    (OPNSENSE_SSH_KNOWN_HOSTS, default ~/.ssh/known_hosts), or
 * 3. the operator opted out with OPNSENSE_SSH_INSECURE_ACCEPT_ANY_HOSTKEY=true,
 *    no fingerprint is pinned, and known_hosts has no entry for the host at
 *    all (of any key type).
 *
 * Everything else is refused before authentication, so no password is sent.
 */

import { createHash, createHmac } from 'crypto';

export interface HostKeyPolicy {
  host: string;
  port: number;
  /** Pinned fingerprints (`SHA256:<base64>`, as `ssh-keygen -lf` prints). */
  pins: string[];
  /** Contents of the known_hosts file, or undefined if there is none. */
  knownHosts?: string;
  /** Accept a key nothing vouches for (warns). */
  acceptAny: boolean;
}

export interface HostKeyDecision {
  ok: boolean;
  fingerprint: string;
  /** Why the key was refused, or a warning when it was accepted insecurely. */
  message?: string;
}

/** OpenSSH-style SHA256 fingerprint of a raw (wire-format) public key. */
export function fingerprintOf(key: Buffer): string {
  return 'SHA256:' + createHash('sha256').update(key).digest('base64').replace(/=+$/, '');
}

/** Key type from the wire format (uint32 length + name), e.g. `ecdsa-sha2-nistp256`. */
export function keyTypeOf(key: Buffer): string {
  if (key.length < 4) return '';
  const len = key.readUInt32BE(0);
  return key.subarray(4, 4 + len).toString('latin1');
}

/** Normalize a pinned fingerprint: trims, and accepts it with or without `SHA256:` and `=` padding. */
export function normalizeFingerprint(pin: string): string {
  const body = pin.trim().replace(/^SHA256:/i, '').replace(/=+$/, '');
  return `SHA256:${body}`;
}

export function parsePins(value: string | undefined): string[] {
  return (value ?? '').split(/[\s,]+/).filter(Boolean).map(normalizeFingerprint);
}

function globToRegExp(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i');
}

/** Does one known_hosts host field (comma list, may be hashed or negated) name `names`? */
function hostFieldMatches(field: string, names: string[]): boolean {
  let matched = false;
  for (const raw of field.split(',')) {
    const negated = raw.startsWith('!');
    const pattern = negated ? raw.slice(1) : raw;
    let hit: boolean;
    if (pattern.startsWith('|1|')) {
      const [, , salt, hash] = pattern.split('|');
      if (!salt || !hash) continue;
      hit = names.some(name =>
        createHmac('sha1', Buffer.from(salt, 'base64')).update(name).digest('base64') === hash);
    } else {
      const re = globToRegExp(pattern);
      hit = names.some(name => re.test(name));
    }
    if (hit && negated) return false;
    if (hit) matched = true;
  }
  return matched;
}

interface KnownKey { type: string; key: string; revoked: boolean }

/** Keys listed for `host`/`port` in a known_hosts file. */
export function knownKeysFor(knownHosts: string, host: string, port: number): KnownKey[] {
  const names = port === 22 ? [host, `[${host}]:22`] : [`[${host}]:${port}`];
  const keys: KnownKey[] = [];
  for (const line of knownHosts.split(/\r?\n/)) {
    const fields = line.trim().split(/\s+/);
    if (!fields[0] || fields[0].startsWith('#')) continue;
    let revoked = false;
    if (fields[0].startsWith('@')) {
      if (fields[0] === '@revoked') revoked = true;
      else continue; // @cert-authority: certificates are not supported here
      fields.shift();
    }
    const [hosts, type, key] = fields;
    if (!hosts || !type || !key) continue;
    if (hostFieldMatches(hosts, names)) keys.push({ type, key, revoked });
  }
  return keys;
}

/**
 * Host key algorithms offered to the server, in OpenSSH's default order.
 * SHA-1 `ssh-rsa` signatures are not offered; RSA keys still work through
 * rsa-sha2-512/256 (the key itself is still of type ssh-rsa).
 */
export const DEFAULT_HOST_KEY_ALGORITHMS = [
  'ssh-ed25519',
  'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521',
  'rsa-sha2-512', 'rsa-sha2-256',
];

/** Signature algorithms that prove a key of the given (known_hosts) type. */
function algorithmsForKeyType(type: string): string[] {
  return type === 'ssh-rsa' ? ['rsa-sha2-512', 'rsa-sha2-256'] : [type];
}

/**
 * Host key algorithms to offer: like OpenSSH, the types known_hosts already
 * lists for this host first, so the server presents a key that can match.
 * Without known_hosts entries (or with a pinned fingerprint), the default order.
 */
export function hostKeyAlgorithmsFor(knownHosts: string | undefined, host: string, port: number): string[] {
  const known = knownHosts ? knownKeysFor(knownHosts, host, port).filter(k => !k.revoked) : [];
  const preferred = known.flatMap(k => algorithmsForKeyType(k.type))
    .filter(alg => DEFAULT_HOST_KEY_ALGORITHMS.includes(alg));
  return [...new Set([...preferred, ...DEFAULT_HOST_KEY_ALGORITHMS])];
}

function howToPin(fingerprint: string, type: string): string {
  const file = type === 'ssh-ed25519' ? 'ed25519' : type.startsWith('ecdsa-') ? 'ecdsa' : type === 'ssh-rsa' ? 'rsa' : '*';
  return `Set OPNSENSE_SSH_HOST_KEY=${fingerprint} after checking that this is the firewall's key ` +
    `(on the firewall: ssh-keygen -lf /etc/ssh/ssh_host_${file}_key.pub), or add the host to known_hosts ` +
    '(ssh to it once). OPNSENSE_SSH_INSECURE_ACCEPT_ANY_HOSTKEY=true skips the check (not recommended).';
}

/** Decide whether to trust the host key the server presented. */
export function verifyHostKey(key: Buffer, policy: HostKeyPolicy): HostKeyDecision {
  const fingerprint = fingerprintOf(key);
  const where = `${policy.host}:${policy.port}`;

  if (policy.pins.length) {
    if (policy.pins.includes(fingerprint)) return { ok: true, fingerprint };
    return {
      ok: false, fingerprint,
      message: `SSH host key for ${where} (${fingerprint}) does not match OPNSENSE_SSH_HOST_KEY. ` +
        'Refusing to connect: the firewall may have been replaced or the connection intercepted. ' +
        'If the firewall\'s key really changed, update OPNSENSE_SSH_HOST_KEY.',
    };
  }

  const type = keyTypeOf(key);
  const encoded = key.toString('base64');
  const known = policy.knownHosts ? knownKeysFor(policy.knownHosts, policy.host, policy.port) : [];
  if (known.some(k => k.revoked && k.key === encoded)) {
    return { ok: false, fingerprint, message: `SSH host key for ${where} (${fingerprint}) is marked @revoked in known_hosts.` };
  }
  const listed = known.filter(k => !k.revoked);
  if (listed.some(k => k.type === type && k.key === encoded)) return { ok: true, fingerprint };
  if (listed.some(k => k.type === type)) {
    return {
      ok: false, fingerprint,
      message: `SSH host key for ${where} (${fingerprint}) does not match its known_hosts entry. ` +
        'Refusing to connect: the firewall may have been replaced or the connection intercepted. ' +
        'If the firewall\'s key really changed, update known_hosts or set OPNSENSE_SSH_HOST_KEY.',
    };
  }

  // known_hosts lists the host, but only with keys of other types. An
  // impostor can choose the type, so this is refused even with the opt-out.
  if (listed.length) {
    return {
      ok: false, fingerprint,
      message: `SSH host key for ${where} (${type} ${fingerprint}) is not the one known_hosts lists for it ` +
        `(${[...new Set(listed.map(k => k.type))].join(', ')}). Refusing to connect. ` + howToPin(fingerprint, type),
    };
  }

  if (policy.acceptAny) {
    return {
      ok: true, fingerprint,
      message: `Accepting unverified SSH host key ${fingerprint} for ${where} ` +
        '(OPNSENSE_SSH_INSECURE_ACCEPT_ANY_HOSTKEY=true). Pin it with OPNSENSE_SSH_HOST_KEY.',
    };
  }
  return {
    ok: false, fingerprint,
    message: `SSH host key for ${where} (${type} ${fingerprint}) is not known, so it cannot be verified. ` + howToPin(fingerprint, type),
  };
}
