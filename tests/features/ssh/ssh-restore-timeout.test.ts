// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// A config restore ends with rc.reload_all, which can take well over the
// default 30 s command timeout. A timed-out command is killed (#94), so the
// restore must give every step enough time instead of stopping the reload (#136).
import { describe, it, expect, jest, afterEach } from '@jest/globals';
import { SSHExecutor, RESTORE_TIMEOUT_MS } from '../../../src/resources/ssh/executor.js';

afterEach(() => { jest.restoreAllMocks(); });

describe('SSHExecutor.restoreConfig', () => {
  it('runs every restore step, including rc.reload_all, with the long restore timeout', async () => {
    const executor = new SSHExecutor({ host: '192.0.2.1', username: 'root', password: 'x' });
    const calls: Array<{ command: string; timeout?: number }> = [];
    jest.spyOn(executor, 'execute').mockImplementation(async (command: string, options?: { timeout?: number }) => {
      calls.push({ command, timeout: options?.timeout });
      return { success: true, stdout: '', stderr: '', exitCode: 0, duration: 1, command, timestamp: new Date().toISOString() };
    });

    const result = await executor.restoreConfig('/conf/backup/config-1.xml');

    expect(result.success).toBe(true);
    expect(calls.map(c => c.command)).toContain('/usr/local/etc/rc.reload_all');
    expect(RESTORE_TIMEOUT_MS).toBeGreaterThanOrEqual(300_000);
    for (const c of calls) expect(c.timeout).toBe(RESTORE_TIMEOUT_MS);
    executor.dispose();
  });
});
