// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Logged errors must keep their message (JSON.stringify(error) is "{}"),
// and logging a cyclic object must not throw.
import { describe, it, expect, jest, afterEach } from '@jest/globals';
import { Logger, LogLevel } from '../../src/utils/logger.js';
import { OPNSenseAPIError } from '../../src/api/client.js';

afterEach(() => { jest.restoreAllMocks(); });

function capture(level = LogLevel.INFO): { logger: Logger; lines: string[] } {
  const lines: string[] = [];
  jest.spyOn(console, 'error').mockImplementation((line: unknown) => { lines.push(String(line)); });
  return { logger: new Logger({ level, timestamp: false }), lines };
}

describe('Logger argument formatting', () => {
  it('prints an Error as name and message', () => {
    const { logger, lines } = capture();
    logger.error('[SSH] Connection error:', new Error('connect ECONNREFUSED 192.0.2.1:22'));
    expect(lines[0]).toContain('Error: connect ECONNREFUSED 192.0.2.1:22');
    expect(lines[0]).not.toContain('{}');
  });

  it('includes the HTTP status of an API error', () => {
    const { logger, lines } = capture();
    logger.warn('Could not get rule:', new OPNSenseAPIError('Forbidden', 403));
    expect(lines[0]).toMatch(/Forbidden \(HTTP 403\)/);
  });

  it('keeps the message of an error nested in an object', () => {
    const { logger, lines } = capture();
    logger.error('Failed:', { error: new TypeError('bad input') });
    expect(lines[0]).toContain('TypeError: bad input');
  });

  it('adds the stack only at DEBUG', () => {
    const quiet = capture();
    quiet.logger.error('x', new Error('boom'));
    expect(quiet.lines[0]).not.toMatch(/\n\s+at /);
    jest.restoreAllMocks();
    const verbose = capture(LogLevel.DEBUG);
    verbose.logger.error('x', new Error('boom'));
    expect(verbose.lines[0]).toMatch(/\n\s+at /);
  });

  it('does not throw on a cyclic object or a bigint', () => {
    const { logger, lines } = capture();
    const a: any = { name: 'a', n: 10n };
    a.self = a;
    expect(() => logger.info('state:', a)).not.toThrow();
    expect(lines[0]).toContain('[Circular]');
    expect(lines[0]).toContain('"10"');
  });
});
