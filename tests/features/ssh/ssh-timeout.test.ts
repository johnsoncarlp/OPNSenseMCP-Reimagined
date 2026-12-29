// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// A command that times out must be stopped on the firewall (KILL, then the
// channel closed), not left running while the next command starts.
import { describe, it, expect, jest, beforeEach, afterEach } from '@jest/globals';
import { EventEmitter } from 'events';

class HangingStream extends EventEmitter {
  stderr = new EventEmitter();
  signal = jest.fn();
  close = jest.fn();
  end = jest.fn();
}

let streams: HangingStream[] = [];
let execDelay = 0;

class FakeSSHClient extends EventEmitter {
  connect = jest.fn(() => { setImmediate(() => this.emit('ready')); return this; });
  exec = jest.fn((_cmd: string, cb: (err: Error | undefined, stream: HangingStream) => void) => {
    const stream = new HangingStream();
    streams.push(stream);
    setTimeout(() => cb(undefined, stream), execDelay);   // never emits 'close'
  });
  end = jest.fn();
}

jest.unstable_mockModule('ssh2', () => ({
  Client: jest.fn().mockImplementation(function () { return new FakeSSHClient(); }),
}));

const ORIGINAL_ENV = { ...process.env };
const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');

let executor: InstanceType<typeof SSHExecutor>;

beforeEach(() => {
  streams = [];
  execDelay = 0;
  process.env = { ...ORIGINAL_ENV, OPNSENSE_SSH_HOST: '192.0.2.1', OPNSENSE_SSH_PASSWORD: 'x' };
  delete process.env.OPNSENSE_DRY_RUN;
  delete process.env.OPNSENSE_READ_ONLY;
  // The executor's idle check must not keep this file's Jest run alive.
  const realSetInterval = global.setInterval;
  jest.spyOn(global, 'setInterval').mockImplementation(((fn: () => void, ms?: number) => realSetInterval(fn, ms).unref()) as any);
  executor = new SSHExecutor({ host: '192.0.2.1', username: 'root', password: 'x' });
});

afterEach(() => {
  (executor as any).dispose?.();
  jest.restoreAllMocks();
  process.env = { ...ORIGINAL_ENV };
});

describe('SSH command timeout', () => {
  it('kills and closes the channel of a timed-out command', async () => {
    const result = await executor.execute('pfctl -s info', { timeout: 30 });
    expect(result.signal).toBe('TIMEOUT');
    expect(result.stderr).toMatch(/timed out; it was sent KILL/);
    expect(streams[0].signal).toHaveBeenCalledWith('KILL');
    expect(streams[0].close).toHaveBeenCalled();
  });

  it('stops a channel that opens only after the timeout', async () => {
    execDelay = 80;
    const result = await executor.execute('pfctl -s info', { timeout: 20 });
    expect(result.signal).toBe('TIMEOUT');
    await new Promise(r => setTimeout(r, 120));
    expect(streams[0].signal).toHaveBeenCalledWith('KILL');
    expect(streams[0].close).toHaveBeenCalled();
  });

  it('kills a timed-out helper script', async () => {
    const result = await executor.runScript('/usr/local/bin/php', '<?php sleep(60);', { mutating: false, timeout: 30 });
    expect(result.signal).toBe('TIMEOUT');
    expect(streams[0].signal).toHaveBeenCalledWith('KILL');
    expect(streams[0].close).toHaveBeenCalled();
  });
});

// rc.reload_all starts Kea, which keeps the channel open for as long as it runs (#273).
describe('a command that leaves a service behind', () => {
  const start = async (run: () => Promise<any>) => {
    const result = run();
    while (!streams.length || !streams[0].listenerCount('exit')) await new Promise(r => setTimeout(r, 5));
    return { result, stream: streams[0] };
  };
  const RUNS: [string, () => Promise<any>][] = [
    ['a command', () => executor.execute('uptime', { timeout: 5000 })],
    ['a helper script', () => executor.runScript('/usr/local/bin/php', '<?php', { mutating: false, timeout: 5000 })],
  ];

  it.each(RUNS)('%s ends with its own exit status, with output that follows it, and is not killed', async (_what, run) => {
    const { result, stream } = await start(run);
    stream.emit('data', Buffer.from('one '));
    stream.emit('exit', 0);
    setTimeout(() => stream.emit('data', Buffer.from('two')), 300);
    expect(await result).toMatchObject({ success: true, exitCode: 0, stdout: 'one two', stderr: '' });
    expect(stream.signal).not.toHaveBeenCalled();
    expect(stream.close).toHaveBeenCalledTimes(1);
  });

  it.each(RUNS)('%s that failed is reported as failed', async (_what, run) => {
    const { result, stream } = await start(run);
    stream.stderr.emit('data', Buffer.from('no such file'));
    stream.emit('exit', 3);
    expect(await result).toMatchObject({ success: false, exitCode: 3, stderr: 'no such file' });
  });

  it('does not wait forever for a service that keeps writing', async () => {
    const { result, stream } = await start(() => executor.execute('uptime', { timeout: 60000 }));
    const chatter = setInterval(() => stream.emit('data', Buffer.from('.')), 200);
    const t0 = Date.now();
    stream.emit('exit', 0);
    expect(await result).toMatchObject({ success: true, exitCode: 0 });
    clearInterval(chatter);
    expect(Date.now() - t0).toBeLessThan(12000);
  }, 20000);

  it('returns at once when the channel closes with the command', async () => {
    const { result, stream } = await start(() => executor.execute('uptime', { timeout: 5000 }));
    const t0 = Date.now();
    stream.emit('data', Buffer.from('up'));
    stream.emit('exit', 0);
    stream.emit('close', 0);
    expect(await result).toMatchObject({ success: true, stdout: 'up' });
    expect(Date.now() - t0).toBeLessThan(500);
    expect(stream.close).not.toHaveBeenCalled();
  });
});
