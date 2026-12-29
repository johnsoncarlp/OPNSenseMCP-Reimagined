// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * Arguments of the fixed ssh_* tools (ssh_test_vlan_connectivity,
 * ssh_backup_config, ssh_restore_config) must never reach the remote shell
 * as anything but one validated, quoted word.
 */
import { describe, it, expect, jest, beforeEach, afterEach } from '@jest/globals';
import { EventEmitter } from 'events';

const sent: string[] = [];

class FakeStream extends EventEmitter {
  stderr = new EventEmitter();
  end = jest.fn();
}

class FakeSSHClient extends EventEmitter {
  connect = jest.fn(() => {
    setImmediate(() => this.emit('ready'));
    return this;
  });
  exec = jest.fn((command: string, cb: (err: Error | undefined, stream: FakeStream) => void) => {
    sent.push(command);
    const stream = new FakeStream();
    cb(undefined, stream);
    setImmediate(() => {
      const out = command.startsWith('ifconfig')
        ? 'igb0: flags=8843<UP>\n\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255\n'
        : 'ok';
      stream.emit('data', Buffer.from(out));
      stream.emit('close', 0, undefined);
    });
  });
  end = jest.fn();
}

jest.unstable_mockModule('ssh2', () => ({
  Client: jest.fn().mockImplementation(function (this: any) {
    return new FakeSSHClient();
  }),
}));

const ORIGINAL_ENV = { ...process.env };

beforeEach(() => {
  jest.resetModules();
  sent.length = 0;
  process.env = { ...ORIGINAL_ENV, OPNSENSE_SSH_HOST: 'opnsense.example.test', OPNSENSE_SSH_PASSWORD: 'x' };
});

afterEach(() => {
  process.env = { ...ORIGINAL_ENV };
});

async function executor() {
  const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
  return new SSHExecutor();
}

describe('testVLANConnectivity', () => {
  it.each([
    ['igb0', '192.0.2.9; pfctl -d'],
    ['igb0', '192.0.2.9 && rm -rf /conf'],
    ['igb0', '$(pfctl -d)'],
    ['igb0; pfctl -d', '192.0.2.9'],
    ['igb0`pfctl -d`', '192.0.2.9'],
    ['igb0 | sh', '192.0.2.9'],
  ])('refuses sourceInterface=%j targetIP=%j in read-only mode without sending anything', async (iface, target) => {
    process.env.OPNSENSE_READ_ONLY = 'true';
    const ssh = await executor();

    await expect(ssh.testVLANConnectivity(iface, target)).rejects.toThrow(/sourceInterface|targetIP/);
    expect(sent).toEqual([]);
  });

  it('refuses the same input in normal mode too', async () => {
    const ssh = await executor();

    await expect(ssh.testVLANConnectivity('igb0', '192.0.2.9; pfctl -d')).rejects.toThrow(/targetIP/);
    expect(sent.join('\n')).not.toContain('pfctl');
  });

  it('runs ping and traceroute with the interface address and no subshell', async () => {
    process.env.OPNSENSE_READ_ONLY = 'true';
    const ssh = await executor();

    const result = await ssh.testVLANConnectivity('igb0', '192.0.2.9');

    expect(result.success).toBe(true);
    expect(sent).toEqual([
      "ifconfig -n 'igb0'",
      "ping -c 3 -S '192.0.2.1' '192.0.2.9'",
      "traceroute -i 'igb0' -m 5 '192.0.2.9'",
    ]);
  });
});

describe('backupConfig', () => {
  it.each([
    'x; rm -rf /conf/backup',
    'x.xml; rm -rf /conf/backup',
    '../config.xml',
    'sub/dir.xml',
    '$(reboot).xml',
    '.hidden.xml',
    'no-extension',
  ])('refuses backupName %j without sending anything', async (name) => {
    const ssh = await executor();

    await expect(ssh.backupConfig(name)).rejects.toThrow(/backupName/);
    expect(sent).toEqual([]);
  });

  it('copies to a quoted path in /conf/backup', async () => {
    const ssh = await executor();

    const result = await ssh.backupConfig('before-change.xml');

    expect(result.success).toBe(true);
    expect(sent).toEqual([
      "cp /conf/config.xml '/conf/backup/before-change.xml'",
      "ls -la '/conf/backup/before-change.xml'",
    ]);
  });

  it('still names the backup itself when no name is given', async () => {
    const ssh = await executor();

    await ssh.backupConfig();

    expect(sent[0]).toMatch(/^cp \/conf\/config\.xml '\/conf\/backup\/config-backup-[0-9TZ-]+\.xml'$/);
  });
});

describe('restoreConfig', () => {
  it.each([
    '/tmp/evil.xml',
    '/conf/backup/../../tmp/evil.xml',
    '/conf/backup/x.xml; pfctl -d',
    '/conf/backup/sub/x.xml',
    '/conf/config.xml',
    'x.xml /conf/config.xml',
    '',
  ])('refuses backupPath %j without sending anything', async (backupPath) => {
    const ssh = await executor();

    await expect(ssh.restoreConfig(backupPath)).rejects.toThrow(/backupPath/);
    expect(sent).toEqual([]);
  });

  it.each([
    ['/conf/backup/config-1700000000.xml', '/conf/backup/config-1700000000.xml'],
    ['config-1700000000.xml', '/conf/backup/config-1700000000.xml'],
  ])('restores %j from %j', async (backupPath, resolved) => {
    const ssh = await executor();

    const result = await ssh.restoreConfig(backupPath);

    expect(result.success).toBe(true);
    expect(sent[1]).toBe(`cp '${resolved}' /conf/config.xml`);
  });
});
