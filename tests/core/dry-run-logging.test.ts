// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * Dry-run and read-only mode log what a write would have sent. The WARN line
 * names the payload's keys only; the payload itself goes to DEBUG, with
 * secret-looking values redacted. LOG_FILE is created owner-only.
 */
import { describe, it, expect, jest, beforeEach } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import path from 'path';

const warn = jest.fn();
const debug = jest.fn();
jest.unstable_mockModule('axios', () => ({
  default: {
    create: jest.fn(() => ({
      get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn(),
      interceptors: { request: { use: jest.fn() }, response: { use: jest.fn() } },
    })),
  },
}));
jest.unstable_mockModule('../../src/utils/logger.js', () => ({
  logger: { warn, debug, info: jest.fn(), error: jest.fn() },
}));

const { OPNSenseAPIClient, payloadKeys, redactPayload } = await import('../../src/api/client.js');

const base = { host: 'https://192.0.2.1', apiKey: 'key', apiSecret: 'secret' };
const payload = { cert: { description: 'web', prv_payload: 'PRIVATE KEY MATERIAL', crt_payload: 'CERT' }, password: 'hunter2' };

beforeEach(() => jest.clearAllMocks());

function warned(): string {
  return JSON.stringify(warn.mock.calls);
}

describe('dry-run and read-only logging', () => {
  it('dry-run logs payload keys, not values, at WARN', async () => {
    const client = new OPNSenseAPIClient({ ...base, dryRun: true });
    await client.post('/haproxy/settings/addCert', payload);
    expect(warned()).toContain('cert.prv_payload');
    expect(warned()).not.toContain('PRIVATE KEY MATERIAL');
    expect(warned()).not.toContain('hunter2');
  });

  it('read-only logs payload keys, not values, at WARN', async () => {
    const client = new OPNSenseAPIClient({ ...base, readOnly: true });
    await expect(client.post('/haproxy/settings/addCert', payload)).rejects.toThrow(/read-only mode/);
    expect(warned()).toContain('password');
    expect(warned()).not.toContain('PRIVATE KEY MATERIAL');
    expect(warned()).not.toContain('hunter2');
  });

  it('logs the redacted payload at DEBUG', async () => {
    const client = new OPNSenseAPIClient({ ...base, dryRun: true });
    await client.post('/haproxy/settings/addCert', payload);
    const logged = JSON.stringify(debug.mock.calls);
    expect(logged).toContain('"description":"web"');
    expect(logged).not.toContain('PRIVATE KEY MATERIAL');
    expect(logged).not.toContain('hunter2');
  });
});

describe('payloadKeys / redactPayload', () => {
  it('lists dotted key paths', () => {
    expect(payloadKeys({ rule: { description: 'x', interface: 'lan' }, apply: true }))
      .toEqual(['rule.description', 'rule.interface', 'apply']);
    expect(payloadKeys(undefined)).toEqual([]);
    expect(payloadKeys({ list: [1, 2] })).toEqual(['list']);
  });

  it('redacts secret-looking values at any depth and keeps the rest', () => {
    expect(redactPayload({ a: { password: 'p', name: 'n' }, items: [{ apiKey: 'k' }] }))
      .toEqual({ a: { password: '[redacted]', name: 'n' }, items: [{ apiKey: '[redacted]' }] });
  });
});

describe('LOG_FILE', () => {
  it('is created readable by the owner only', async () => {
    const { Logger, LogLevel } = await jest.requireActual<typeof import('../../src/utils/logger.js')>('../../src/utils/logger.js');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opnsense-mcp-log-'));
    const file = path.join(dir, 'server.log');
    const spy = jest.spyOn(console, 'error').mockImplementation(() => {});
    try {
      const log = new Logger({ logFile: file, level: LogLevel.ERROR });
      log.error('test line');
      for (let i = 0; i < 50 && !fs.existsSync(file); i++) await new Promise(r => setTimeout(r, 10));
      expect(fs.statSync(file).mode & 0o777).toBe(0o600);
    } finally {
      spy.mockRestore();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
