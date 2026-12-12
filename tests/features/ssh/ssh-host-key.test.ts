// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * SSH host key verification: a key is trusted only if it matches a pinned
 * fingerprint or a known_hosts entry, unless the operator opts out.
 */
import { describe, it, expect, jest, beforeEach, afterEach } from '@jest/globals';
import { EventEmitter } from 'events';
import { createHash, createHmac, randomBytes } from 'crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

/** A wire-format public key: uint32 length + type name + key bytes. */
function makeKey(type = 'ecdsa-sha2-nistp256'): Buffer {
  const name = Buffer.from(type, 'latin1');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(name.length);
  return Buffer.concat([len, name, randomBytes(64)]);
}
const fp = (key: Buffer) => 'SHA256:' + createHash('sha256').update(key).digest('base64').replace(/=+$/, '');
const line = (host: string, key: Buffer, type = 'ecdsa-sha2-nistp256') => `${host} ${type} ${key.toString('base64')}`;
function hashed(host: string): string {
  const salt = randomBytes(20);
  return `|1|${salt.toString('base64')}|${createHmac('sha1', salt).update(host).digest('base64')}`;
}

const presented = makeKey();
const other = makeKey();

describe('verifyHostKey', () => {
  let verifyHostKey: typeof import('../../../src/resources/ssh/host-key.js').verifyHostKey;
  beforeEach(async () => {
    ({ verifyHostKey } = await import('../../../src/resources/ssh/host-key.js'));
  });
  const policy = { host: 'fw.example.test', port: 22, pins: [] as string[], acceptAny: false };

  it('accepts a key matching the pin', () => {
    expect(verifyHostKey(presented, { ...policy, pins: [fp(presented)] }).ok).toBe(true);
  });

  it('refuses a key that does not match the pin, even with the opt-out set', () => {
    const d = verifyHostKey(presented, { ...policy, pins: [fp(other)], acceptAny: true });
    expect(d.ok).toBe(false);
    expect(d.message).toMatch(/does not match OPNSENSE_SSH_HOST_KEY/);
  });

  it('refuses an unknown key by default and says how to pin it', () => {
    const d = verifyHostKey(presented, policy);
    expect(d.ok).toBe(false);
    expect(d.message).toContain(`OPNSENSE_SSH_HOST_KEY=${fp(presented)}`);
    expect(d.message).toMatch(/OPNSENSE_SSH_INSECURE_ACCEPT_ANY_HOSTKEY/);
  });

  it('accepts an unknown key with the opt-out, with a warning', () => {
    const d = verifyHostKey(presented, { ...policy, acceptAny: true });
    expect(d.ok).toBe(true);
    expect(d.message).toMatch(/unverified/);
  });

  it('accepts a key listed in known_hosts (plain, hashed, and [host]:port)', () => {
    expect(verifyHostKey(presented, { ...policy, knownHosts: line('fw.example.test', presented) }).ok).toBe(true);
    expect(verifyHostKey(presented, { ...policy, knownHosts: line(hashed('fw.example.test'), presented) }).ok).toBe(true);
    expect(verifyHostKey(presented, { ...policy, port: 2222, knownHosts: line('[fw.example.test]:2222', presented) }).ok).toBe(true);
  });

  it('refuses a key that contradicts known_hosts, even with the opt-out set', () => {
    const d = verifyHostKey(presented, { ...policy, acceptAny: true, knownHosts: line('fw.example.test', other) });
    expect(d.ok).toBe(false);
    expect(d.message).toMatch(/does not match its known_hosts entry/);
  });

  it('refuses a key of another type when known_hosts lists the host, even with the opt-out', () => {
    const rsa = makeKey('ssh-rsa');
    const d = verifyHostKey(rsa, { ...policy, acceptAny: true, knownHosts: line('fw.example.test', presented) });
    expect(d.ok).toBe(false);
    expect(d.message).toMatch(/not the one known_hosts lists/);
  });

  it('does not use an entry for another host or port', () => {
    expect(verifyHostKey(presented, { ...policy, knownHosts: line('other.example.test', presented) }).ok).toBe(false);
    expect(verifyHostKey(presented, { ...policy, port: 2222, knownHosts: line('fw.example.test', presented) }).ok).toBe(false);
  });

  it('refuses a @revoked key', () => {
    const d = verifyHostKey(presented, { ...policy, acceptAny: true, knownHosts: '@revoked * ecdsa-sha2-nistp256 ' + presented.toString('base64') });
    expect(d.ok).toBe(false);
  });
});

// ---- SSHExecutor: the verifier runs before authentication ----

let serverKey = presented;
const authenticated: string[] = [];
/** Algorithms each connection offered (cfg.algorithms.serverHostKey). */
const offered: string[][] = [];
/**
 * Like ssh2 on a real socket: after a failed handshake, 'close' follows the
 * 'error' later. With lateClose, it arrives while the next attempt is
 * starting (after its Client is created, before its handlers are attached).
 */
let lateClose = false;
const awaitingClose: EventEmitter[] = [];

class FakeSSHClient extends EventEmitter {
  connect = jest.fn((cfg: any) => {
    offered.push(cfg.algorithms?.serverHostKey ?? []);
    setImmediate(() => {
      // ssh2 calls hostVerifier with the raw key before sending credentials.
      if (cfg.hostVerifier && cfg.hostVerifier(serverKey) === false) {
        this.emit('error', new Error('Host denied (verification failed)'));
        if (lateClose) awaitingClose.push(this); else this.emit('close');
        return;
      }
      authenticated.push(cfg.password);
      this.emit('ready');
    });
    return this;
  });
  exec = jest.fn((_c: string, cb: (err: Error | undefined, stream: any) => void) => {
    const stream: any = new EventEmitter();
    stream.stderr = new EventEmitter();
    cb(undefined, stream);
    setImmediate(() => { stream.emit('data', Buffer.from('ok')); stream.emit('close', 0); });
  });
  end = jest.fn();
}

jest.unstable_mockModule('ssh2', () => ({
  Client: jest.fn().mockImplementation(function (this: any) {
    const earlier = awaitingClose.splice(0);
    queueMicrotask(() => earlier.forEach(c => c.emit('close')));
    return new FakeSSHClient();
  }),
}));

describe('SSHExecutor host key check', () => {
  const ORIGINAL_ENV = { ...process.env };
  let dir: string;

  beforeEach(() => {
    jest.resetModules();
    authenticated.length = 0;
    offered.length = 0;
    lateClose = false;
    awaitingClose.length = 0;
    serverKey = presented;
    dir = mkdtempSync(join(tmpdir(), 'hostkey-'));
    process.env = {
      ...ORIGINAL_ENV,
      OPNSENSE_SSH_HOST: 'fw.example.test',
      OPNSENSE_SSH_PASSWORD: 'secret',
      OPNSENSE_SSH_KNOWN_HOSTS: join(dir, 'known_hosts'),
    };
    delete process.env.OPNSENSE_SSH_HOST_KEY;
    delete process.env.OPNSENSE_SSH_INSECURE_ACCEPT_ANY_HOSTKEY;
  });

  afterEach(() => {
    process.env = { ...ORIGINAL_ENV };
    rmSync(dir, { recursive: true, force: true });
  });

  async function run() {
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    return new SSHExecutor().execute('uptime');
  }

  it('refuses an unknown host key and never sends the password', async () => {
    await expect(run()).rejects.toThrow(/not known.*OPNSENSE_SSH_HOST_KEY=SHA256:/s);
    expect(authenticated).toEqual([]);
  });

  it('refuses a host key that differs from the pin (impostor)', async () => {
    process.env.OPNSENSE_SSH_HOST_KEY = fp(other);
    await expect(run()).rejects.toThrow(/does not match OPNSENSE_SSH_HOST_KEY/);
    expect(authenticated).toEqual([]);
  });

  it('connects when the key matches the pin', async () => {
    process.env.OPNSENSE_SSH_HOST_KEY = fp(presented);
    await expect(run()).resolves.toMatchObject({ success: true });
    expect(authenticated).toEqual(['secret']);
  });

  it('connects when the key is in known_hosts', async () => {
    writeFileSync(join(dir, 'known_hosts'), line('fw.example.test', presented) + '\n');
    await expect(run()).resolves.toMatchObject({ success: true });
  });

  it('refuses when known_hosts has a different key for the host', async () => {
    writeFileSync(join(dir, 'known_hosts'), line('fw.example.test', other) + '\n');
    await expect(run()).rejects.toThrow(/known_hosts/);
    expect(authenticated).toEqual([]);
  });

  it('connects to an unknown key with the documented opt-out', async () => {
    process.env.OPNSENSE_SSH_INSECURE_ACCEPT_ANY_HOSTKEY = 'true';
    await expect(run()).resolves.toMatchObject({ success: true });
  });
});

describe('host key algorithms offered', () => {
  let hostKeyAlgorithmsFor: typeof import('../../../src/resources/ssh/host-key.js').hostKeyAlgorithmsFor;
  beforeEach(async () => {
    ({ hostKeyAlgorithmsFor } = await import('../../../src/resources/ssh/host-key.js'));
  });

  it('uses the OpenSSH default order without SHA-1 ssh-rsa', () => {
    expect(hostKeyAlgorithmsFor(undefined, 'fw.example.test', 22)).toEqual([
      'ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'rsa-sha2-512', 'rsa-sha2-256',
    ]);
  });

  it('puts the key types known_hosts lists for the host first', () => {
    const kh = [line('fw.example.test', makeKey('ecdsa-sha2-nistp256')), line('other.example.test', makeKey('ssh-ed25519'), 'ssh-ed25519')].join('\n');
    expect(hostKeyAlgorithmsFor(kh, 'fw.example.test', 22).slice(0, 2)).toEqual(['ecdsa-sha2-nistp256', 'ssh-ed25519']);
    const rsa = line('fw.example.test', makeKey('ssh-rsa'), 'ssh-rsa');
    expect(hostKeyAlgorithmsFor(rsa, 'fw.example.test', 22).slice(0, 3)).toEqual(['rsa-sha2-512', 'rsa-sha2-256', 'ssh-ed25519']);
    expect(hostKeyAlgorithmsFor(rsa, 'fw.example.test', 22)).not.toContain('ssh-rsa');
  });

  it('tells which host key file on the firewall to check', async () => {
    const { verifyHostKey } = await import('../../../src/resources/ssh/host-key.js');
    const policy = { host: 'fw.example.test', port: 22, pins: [], knownHosts: '', acceptAny: false };
    expect(verifyHostKey(makeKey('ssh-ed25519'), policy).message).toMatch('/etc/ssh/ssh_host_ed25519_key.pub');
    expect(verifyHostKey(makeKey('ecdsa-sha2-nistp256'), policy).message).toMatch('/etc/ssh/ssh_host_ecdsa_key.pub');
  });
});

describe('SSHExecutor connection attempts', () => {
  const ORIGINAL_ENV = { ...process.env };
  let dir: string;

  beforeEach(() => {
    jest.resetModules();
    authenticated.length = 0;
    offered.length = 0;
    lateClose = false;
    awaitingClose.length = 0;
    serverKey = presented;
    dir = mkdtempSync(join(tmpdir(), 'hostkey-'));
    process.env = {
      ...ORIGINAL_ENV,
      OPNSENSE_SSH_HOST: 'fw.example.test',
      OPNSENSE_SSH_PASSWORD: 'secret',
      OPNSENSE_SSH_KNOWN_HOSTS: join(dir, 'known_hosts'),
    };
    delete process.env.OPNSENSE_SSH_HOST_KEY;
    delete process.env.OPNSENSE_SSH_INSECURE_ACCEPT_ANY_HOSTKEY;
  });

  afterEach(() => {
    process.env = { ...ORIGINAL_ENV };
    rmSync(dir, { recursive: true, force: true });
  });

  it('offers ED25519 first, and the known_hosts key type first when there is one', async () => {
    const ed = makeKey('ssh-ed25519');
    serverKey = ed;
    process.env.OPNSENSE_SSH_HOST_KEY = fp(ed);
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    await expect(new SSHExecutor().execute('uptime')).resolves.toMatchObject({ success: true });
    expect(offered[0][0]).toBe('ssh-ed25519');
    expect(offered[0]).not.toContain('ssh-rsa');

    jest.resetModules();
    delete process.env.OPNSENSE_SSH_HOST_KEY;
    serverKey = presented;
    writeFileSync(join(dir, 'known_hosts'), line('fw.example.test', presented) + '\n');
    const again = await import('../../../src/resources/ssh/executor.js');
    await expect(new again.SSHExecutor().execute('uptime')).resolves.toMatchObject({ success: true });
    expect(offered[1][0]).toBe('ecdsa-sha2-nistp256');
  });

  it('reports only the host-key error when a late close of a failed attempt overlaps the next one', async () => {
    // The next attempt reads known_hosts (async) when the previous client's
    // 'close' arrives; that close must not clear the new client.
    lateClose = true;
    writeFileSync(join(dir, 'known_hosts'), '# nothing for this host\n');
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const batch = await new SSHExecutor().executeBatch(['uptime', 'df -h', 'pfctl -s info']);

    expect(batch.success).toBe(false);
    for (const r of batch.results) {
      expect(r.stderr).toMatch(/is not known/);
      expect(r.stderr).not.toMatch(/Cannot read properties of null/);
    }
    expect(authenticated).toEqual([]);
  });
});
