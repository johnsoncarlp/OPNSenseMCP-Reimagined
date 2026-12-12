// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

/**
 * Unit tests for SSHExecutor's dry-run / read-only safety gating.
 *
 * The SSH executor is a separate blast-radius surface from the OPNsense API
 * client: it runs whitelisted shell commands (including `rm`, `pfctl`,
 * `configctl`, `service`) directly on the router over SSH. OPNSENSE_DRY_RUN
 * and OPNSENSE_READ_ONLY must stop anything but a small set of known
 * read-only commands from ever reaching the SSH connection.
 */
import { describe, it, expect, jest, beforeEach, afterEach } from '@jest/globals';
import { EventEmitter } from 'events';

class FakeStream extends EventEmitter {
  stderr = new EventEmitter();
}

class FakeSSHClient extends EventEmitter {
  connect = jest.fn(() => {
    // Simulate an async, successful SSH handshake.
    setImmediate(() => this.emit('ready'));
    return this;
  });
  exec = jest.fn((_command: string, cb: (err: Error | undefined, stream: FakeStream) => void) => {
    const stream = new FakeStream();
    cb(undefined, stream);
    setImmediate(() => {
      stream.emit('data', Buffer.from('ok'));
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
  process.env = { ...ORIGINAL_ENV, OPNSENSE_SSH_HOST: 'opnsense.example.test', OPNSENSE_SSH_PASSWORD: 'x' };
});

afterEach(() => {
  process.env = { ...ORIGINAL_ENV };
});

describe('SSHExecutor read-only mode', () => {
  it('blocks a mutating command without opening an SSH connection', async () => {
    process.env.OPNSENSE_READ_ONLY = 'true';
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const executor = new SSHExecutor();

    const result = await executor.execute('pfctl -d'); // disables the firewall — must never run

    expect(result.success).toBe(false);
    expect(result.stderr).toMatch(/read-only mode/i);
    expect(result.exitCode).toBe(1);
  });

  it('blocks rm even though it is on the base command whitelist', async () => {
    process.env.OPNSENSE_READ_ONLY = 'true';
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const executor = new SSHExecutor();

    const result = await executor.execute('rm /conf/config.xml');

    expect(result.success).toBe(false);
    expect(result.stderr).toMatch(/read-only mode/i);
  });

  it('still allows a known read-only diagnostic command through', async () => {
    process.env.OPNSENSE_READ_ONLY = 'true';
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const executor = new SSHExecutor();

    const result = await executor.execute('netstat -rn');

    expect(result.success).toBe(true);
    expect(result.exitCode).toBe(0);
  });
});

describe('SSHExecutor read-only mode: commands that only look read-only', () => {
  // Each starts with an allowed command but changes state: extra flags,
  // a value assignment, or a second command through shell metacharacters.
  const bypasses = [
    'pfctl -s info -d',
    'pfctl -s rules -F all',
    'pfctl -sr -e',
    'pfctl -t blocklist -T flush',
    'sysctl net.inet.ip.forwarding=0',
    'sysctl -f /tmp/x.conf',
    'date 202601010000',
    'arp -a -d',
    'ifconfig igb0 mtu 1280',
    'ifconfig igb0 inet 192.0.2.1/24',
    'ifconfig igb0 up',
    'netstat -s -z',
    'ping -f 192.0.2.1',
    'route get default; route flush',
    'cat /dev/null; configctl filter reload',
    'ls && rm /conf/config.xml',
    'grep x $(pfctl -d)',
    'grep x `pfctl -d`',
    'cat /tmp/x > /conf/config.xml',
    'cat /tmp/x | sh',
    'cat x\npfctl -d',
    'cat x\nrm /conf/config.xml',
    "pfctl -s info '-d'",
    'service unbound restart',
    'xmllint --noout --output /conf/config.xml /tmp/x.xml',
    // Loads the if_vxlan kernel module if it is missing (no -n).
    'ifconfig vxlan0',
    'ifconfig -n igb0 -m',
    // Unbounded or flooding.
    'ping 192.0.2.1',
    'ping -c 100 192.0.2.1',
    'ping -c 3 -i 0.001 192.0.2.1',
    'ping -c 3 -s 65000 192.0.2.1',
    'netstat -w 1',
    'top',
    'top -s 1 -d 1000',
    'top -b -d 100',
    'traceroute -m 255 192.0.2.1',
    'cat /dev/zero',
    'grep x /dev/random',
    'cat',
    // Globs and anchors.
    'ls *',
    'pfctl -s rules -a /*',
    'pfctl -s rules -a ../x',
    'cat /conf/config.xm?',
    // xmllint without --nonet, or fetching a URL.
    'xmllint --noout /tmp/x.xml',
    'xmllint --noout --nonet http://192.0.2.1/x.xml',
    'sudo pfctl -s info -d',
  ];

  it.each(bypasses)('blocks %s', async (command) => {
    process.env.OPNSENSE_READ_ONLY = 'true';
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const executor = new SSHExecutor();

    const result = await executor.execute(command);

    expect(result.success).toBe(false);
    expect(result.stderr).toMatch(/read-only mode/i);
  });

  it.each(bypasses)('simulates %s in dry-run mode instead of running it', async (command) => {
    process.env.OPNSENSE_DRY_RUN = 'true';
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const executor = new SSHExecutor();

    const result = await executor.execute(command);

    expect(result.stdout).toMatch(/^DRY RUN/);
  });

  const reads = [
    'pfctl -s info',
    'pfctl -sr',
    'pfctl -s rules -v',
    'pfctl -vvs states',
    'pfctl -t blocklist -T show',
    'sysctl -n net.inet.ip.forwarding',
    'sysctl -a',
    'date',
    'date -u +%s',
    'arp -an',
    'arp -a -n',
    'ifconfig',
    'ifconfig -n igb0',
    'ifconfig -nv igb0',
    'ifconfig -l',
    'ifconfig -a',
    'route -n get default',
    'route get 192.0.2.1',
    'netstat -rn',
    'netstat -s',
    'ping -c 3 192.0.2.1',
    'traceroute -i igb0 -m 5 192.0.2.1',
    'cat /conf/config.xml',
    "grep 'inet ' /tmp/x",
    'service unbound status',
    'xmllint --noout --nonet /tmp/config_nat_123.xml',
    'sudo pfctl -s info',
    'top -b -n 1',
    'top -b -d 2 -s 1 20',
    'pfctl -s rules -a openvpn/sub',
    'route -n get ::1',
    'ping -c 10 -i 1 -s 1472 192.0.2.1',
    'cat /tmp/x',
  ];

  it.each(reads)('still runs %s', async (command) => {
    process.env.OPNSENSE_READ_ONLY = 'true';
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const executor = new SSHExecutor();

    const result = await executor.execute(command);

    expect(result.success).toBe(true);
    expect(result.stdout).toBe('ok');
  });

  it('keeps ssh_system_status working in read-only mode (no pipes)', async () => {
    process.env.OPNSENSE_READ_ONLY = 'true';
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const executor = new SSHExecutor();

    const result = await executor.getSystemStatus();

    expect(result.success).toBe(true);
    expect(result.stderr).not.toMatch(/read-only mode/i);
  });
});

describe('SSHExecutor dry-run mode', () => {
  it('simulates a mutating command instead of running it', async () => {
    process.env.OPNSENSE_DRY_RUN = 'true';
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const executor = new SSHExecutor();

    const result = await executor.execute('configctl filter reload');

    expect(result.success).toBe(true); // simulated success, not a real failure
    expect(result.stdout).toMatch(/DRY RUN/);
    expect(result.stdout).toContain('configctl filter reload');
  });

  it('still allows a known read-only diagnostic command through', async () => {
    process.env.OPNSENSE_DRY_RUN = 'true';
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const executor = new SSHExecutor();

    const result = await executor.execute('pfctl -s rules');

    expect(result.success).toBe(true);
    expect(result.stdout).toBe('ok'); // came from the fake SSH stream, i.e. it really "ran"
  });
});

describe('SSHExecutor xmllint whitelisting (issue #96)', () => {
  it('accepts the xmllint validation step used by the NAT save path', async () => {
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const executor = new SSHExecutor();

    // saveNATConfigViaSSH() runs this with stopOnError: true. While xmllint was
    // missing from the whitelist the batch aborted here, so every
    // nat_create_port_forward call failed with "Command not in whitelist".
    const result = await executor.execute('xmllint --noout /tmp/config_nat_123.xml');

    expect(result.stderr).not.toMatch(/not in whitelist/i);
  });

  it('treats xmllint --noout --nonet as read-only, so it survives read-only mode', async () => {
    process.env.OPNSENSE_READ_ONLY = 'true';
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const executor = new SSHExecutor();

    const result = await executor.execute('xmllint --noout --nonet /tmp/config_nat_123.xml');

    expect(result.success).toBe(true);
    expect(result.stderr).not.toMatch(/read-only mode/i);
  });

  it('does not treat the writing form of xmllint as read-only', async () => {
    process.env.OPNSENSE_READ_ONLY = 'true';
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const executor = new SSHExecutor();

    // --output writes a file, so read-only mode must still block it.
    const result = await executor.execute('xmllint --output /conf/config.xml /tmp/x.xml');

    expect(result.success).toBe(false);
    expect(result.stderr).toMatch(/read-only mode/i);
  });
});

describe('SSHExecutor normal mode (regression)', () => {
  it('runs a whitelisted mutating command as before', async () => {
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const executor = new SSHExecutor();

    const result = await executor.execute('configctl filter reload');

    expect(result.success).toBe(true);
    expect(result.stdout).toBe('ok');
  });

  it('still rejects a command outside the base whitelist', async () => {
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const executor = new SSHExecutor();

    const result = await executor.execute('shutdown -r now');

    expect(result.success).toBe(false);
    expect(result.stderr).toMatch(/not in whitelist/i);
  });
});
