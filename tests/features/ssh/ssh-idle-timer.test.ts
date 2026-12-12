// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// The SSH executor's idle-disconnect check must not keep the process alive,
// must stop on dispose(), and the server shares one executor with NAT
// instead of each building its own.
import { describe, it, expect, jest, afterEach } from '@jest/globals';
import { SSHExecutor } from '../../../src/resources/ssh/executor.js';
import { NATResource } from '../../../src/resources/firewall/nat.js';

afterEach(() => { jest.restoreAllMocks(); });

function newExecutor() {
  const spy = jest.spyOn(global, 'setInterval');
  const executor = new SSHExecutor({ host: '192.0.2.1', username: 'root', password: 'x' });
  const timer = spy.mock.results[0].value as NodeJS.Timeout;
  return { executor, timer };
}

describe('SSHExecutor idle timer', () => {
  it('does not keep the process alive', () => {
    const { executor, timer } = newExecutor();
    expect(timer.hasRef()).toBe(false);
    executor.dispose();
  });

  it('is cleared by dispose()', () => {
    const { executor, timer } = newExecutor();
    const clear = jest.spyOn(global, 'clearInterval');
    executor.dispose();
    expect(clear).toHaveBeenCalledWith(timer);
  });
});

describe('NATResource', () => {
  it('uses the executor it is given instead of building another', () => {
    const { executor } = newExecutor();
    const spy = jest.spyOn(global, 'setInterval');
    spy.mockClear();
    const nat = new NATResource({} as any, executor);
    expect((nat as any).sshExecutor).toBe(executor);
    expect(spy).not.toHaveBeenCalled();
    executor.dispose();
  });

  it('accepts null for "SSH not configured"', () => {
    const nat = new NATResource({} as any, null);
    expect((nat as any).sshExecutor).toBeNull();
  });
});
