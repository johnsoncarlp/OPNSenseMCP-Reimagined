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
  end = jest.fn();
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
  // Each starts with an allowed command but changes state: extra flags or a
  // value assignment.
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
    'cat //dev/zero',
    'cat /tmp/../dev/zero',
    'cat ../dev/zero',
    'grep -f/dev/zero x /etc/hosts',
    'xmllint --noout --nonet //dev/zero',
    'cat',
    // Anchors.
    'pfctl -s rules -a ../x',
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

  // A second command, redirection or a wildcard: refused in every mode, so a
  // dry run does not claim it would have run.
  const notSimple = [
    'route get default; route flush',
    'cat /dev/null; configctl filter reload',
    'ls && rm /conf/config.xml',
    'grep x $(pfctl -d)',
    'grep x `pfctl -d`',
    'cat /tmp/x > /conf/config.xml',
    'cat /tmp/x | sh',
    'cat x\npfctl -d',
    'cat x\nrm /conf/config.xml',
    'ls *',
    'pfctl -s rules -a /*',
    'cat /conf/config.xm?',
  ];

  it.each(['OPNSENSE_READ_ONLY', 'OPNSENSE_DRY_RUN'].flatMap(mode => notSimple.map(c => [mode, c])))('%s: refuses %j without connecting', async (mode, command) => {
    process.env[mode] = 'true';
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const executor = new SSHExecutor();

    const result = await executor.execute(command);

    expect(result.success).toBe(false);
    expect(result.stderr).toMatch(/one simple command/);
    expect(result.stdout).toBe('');
    expect((executor as any).client).toBeNull();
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

describe('SSHExecutor normal mode: one allowlisted command at a time', () => {
  const sent = async (command: any, options?: { sudo?: boolean }) => {
    delete process.env.OPNSENSE_READ_ONLY;
    delete process.env.OPNSENSE_DRY_RUN;
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const executor = new SSHExecutor();
    const result = await executor.execute(command, options);
    return { result, exec: (executor as any).client?.exec.mock.calls.map((c: any[]) => c[0]) ?? [] };
  };

  it.each([
    // a second command after an allowed one
    'ls; id', 'uptime && id', 'uptime || id', 'ls | sh', 'ls & id', 'ls\nid', 'ls\rid',
    'ls $(id)', 'ls `id`', 'ls "$(id)"', 'ls > /tmp/x', 'cat < /etc/passwd', 'sudo ls; id',
    // an allowed name that is only the start of another one
    'catx /etc/passwd', 'lsof', 'rmdir /tmp/x', 'sudo killall x', 'psql', 'dd if=/dev/zero', 'ls/../../bin/sh',
    '/usr/local/etc/rc.reload_all.sh', '/usr/local/opnsense/scripts/../../../../bin/sh -c id',
    '/usr/local/opnsense/scripts/', '/usr/local/opnsense/scripts/x/../..',
    // service(8) runs <rc dir>/<name>, so a path as the name starts any program
    'service ../../bin/sh -c id', 'sudo service ../../bin/sh', 'service -v ../../bin/sh', "service '../../bin/sh'",
    // sudo with its own options, assignments, interpreters that start programs
    'sudo -s ls', 'sudo', 'sudo sudo ls', 'PATH=/tmp ls', "awk 'BEGIN{system(\"id\")}'",
    // not a command at all
    '', ' ', "ls 'x", '"" ls',
  ])('refuses %j without connecting', async (command) => {
    const { result, exec } = await sent(command);
    expect(result.success).toBe(false);
    expect(result.stderr).toMatch(/not in whitelist|one simple command|service takes/);
    expect(exec).toEqual([]);
  });

  it.each([[['ls', '; id']], [['ls']], [{}], [1]])('refuses %j, which is not a string', async (command) => {
    const { result, exec } = await sent(command);
    expect(result.success).toBe(false);
    expect(exec).toEqual([]);
  });

  it.each([
    'configctl filter reload', 'service unbound restart', 'rm /tmp/x', 'sudo pfctl -f /tmp/rules.debug', "sed -i '' 's/a/b/' /tmp/x",
    "cp /conf/config.xml '/conf/backup/a.xml'",
    '/usr/local/opnsense/scripts/filter/list_states.py --limit 5', '  uptime', 'sysctl net.inet.ip.forwarding=1',
  ])('sends %j as it is', async (command) => {
    const { result, exec } = await sent(command);
    expect(result.success).toBe(true);
    expect(exec).toEqual([command]);
  });

  it('runs rc.reload_all apart from the session (ssh-timeout.test.ts)', async () => {
    const { result, exec } = await sent('/usr/local/etc/rc.reload_all');
    expect(result.success).toBe(true);
    expect(exec).toEqual(['/bin/sh']);
  });

  it('checks the command the same way with the sudo option', async () => {
    expect((await sent('ls; id', { sudo: true })).exec).toEqual([]);
    expect((await sent('uptime', { sudo: true })).exec).toEqual(['sudo uptime']);
  });

  it('says how to run several commands', async () => {
    expect((await sent('uptime; df -h')).result.stderr).toMatch(/ssh_batch_execute/);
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
