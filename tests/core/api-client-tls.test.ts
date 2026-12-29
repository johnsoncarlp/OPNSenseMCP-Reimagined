// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * TLS options of the OPNsense API client: OPNSENSE_CA_PATH goes to the HTTPS
 * agent, and turning verification off or using http:// logs a warning.
 */
import { describe, it, expect, jest, beforeEach, afterEach } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import path from 'path';

const create = jest.fn((_config: any) => ({
  get: jest.fn(),
  post: jest.fn(),
  interceptors: {
    request: { use: jest.fn() },
    response: { use: jest.fn() },
  },
}));
const warn = jest.fn();

jest.unstable_mockModule('axios', () => ({ default: { create } }));
jest.unstable_mockModule('../../src/utils/logger.js', () => ({
  logger: { warn, info: jest.fn(), debug: jest.fn(), error: jest.fn() },
}));

const { OPNSenseAPIClient } = await import('../../src/api/client.js');

const base = { host: 'https://192.0.2.1', apiKey: 'key', apiSecret: 'secret' };
let dir: string;

beforeEach(() => {
  jest.clearAllMocks();
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opnsense-mcp-tls-'));
});

afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

const agentOptions = () => (create.mock.calls[0][0] as any).httpsAgent.options;

describe('OPNSenseAPIClient TLS', () => {
  it('verifies certificates by default, without a warning', () => {
    new OPNSenseAPIClient(base);
    expect(agentOptions().rejectUnauthorized).toBe(true);
    expect(agentOptions().ca).toBeUndefined();
    expect(warn).not.toHaveBeenCalled();
  });

  it('passes the CA file to the HTTPS agent', () => {
    const ca = path.join(dir, 'ca.pem');
    fs.writeFileSync(ca, '-----BEGIN CERTIFICATE-----\nnot a real certificate\n-----END CERTIFICATE-----\n');
    new OPNSenseAPIClient({ ...base, caPath: ca });
    expect(agentOptions().ca.toString()).toContain('not a real certificate');
    expect(agentOptions().rejectUnauthorized).toBe(true);
    expect(warn).not.toHaveBeenCalled();
  });

  it('fails when the CA file cannot be read', () => {
    expect(() => new OPNSenseAPIClient({ ...base, caPath: path.join(dir, 'missing.pem') })).toThrow(/ENOENT.*missing\.pem/);
  });

  it('warns when certificate verification is off', () => {
    new OPNSenseAPIClient({ ...base, verifySsl: false });
    expect(agentOptions().rejectUnauthorized).toBe(false);
    expect(warn).toHaveBeenCalledWith(expect.stringMatching(/verification is off/));
  });

  it('warns when the host uses http://', () => {
    new OPNSenseAPIClient({ ...base, host: 'http://192.0.2.1' });
    expect(warn).toHaveBeenCalledWith(expect.stringMatching(/unencrypted/));
  });
});
