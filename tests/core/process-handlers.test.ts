// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// An uncaught exception must end the process (the MCP client restarts it)
// instead of leaving the server running in an unknown state.
import { describe, it, expect, jest, afterEach } from '@jest/globals';
import { EventEmitter } from 'events';
import { installProcessHandlers } from '../../src/utils/process-handlers.js';

afterEach(() => { jest.restoreAllMocks(); });

function setup() {
  const lines: string[] = [];
  jest.spyOn(console, 'error').mockImplementation((line: unknown) => { lines.push(String(line)); });
  const proc = new EventEmitter();
  const exit = jest.fn();
  installProcessHandlers(proc as any, exit);
  return { proc, exit, lines };
}

describe('process handlers', () => {
  it('logs an uncaught exception with its message and exits with 1', () => {
    const { proc, exit, lines } = setup();
    proc.emit('uncaughtException', new Error('stream callback failed'));
    expect(exit).toHaveBeenCalledWith(1);
    expect(lines.join('\n')).toContain('stream callback failed');
  });

  it('logs an unhandled rejection by its reason, without the promise, and keeps running', () => {
    const { proc, exit, lines } = setup();
    proc.emit('unhandledRejection', new Error('late failure'), Promise.resolve());
    expect(exit).not.toHaveBeenCalled();
    expect(lines.join('\n')).toContain('late failure');
    expect(lines.join('\n')).not.toContain('"promise"');
  });
});
