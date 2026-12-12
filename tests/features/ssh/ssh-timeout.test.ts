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
