// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * The client does not follow redirects (#47). A redirect must fail with a
 * message that says where the firewall pointed, not a bare "API error 301" (#99).
 */
import { describe, it, expect, jest } from '@jest/globals';

const get = jest.fn<(...args: any[]) => Promise<any>>();
const post = jest.fn<(...args: any[]) => Promise<any>>();
jest.unstable_mockModule('axios', () => ({
  default: {
    create: jest.fn(() => ({
      get, post,
      interceptors: { request: { use: jest.fn() }, response: { use: jest.fn() } },
    })),
  },
}));

const { OPNSenseAPIClient, OPNSenseAPIError } = await import('../../src/api/client.js');

const redirect = {
  status: 301,
  statusText: 'Moved Permanently',
  headers: { location: 'https://192.0.2.1/api/core/firmware/status' },
  data: '',
};

function client() {
  return new OPNSenseAPIClient({ host: 'http://192.0.2.1', apiKey: 'key', apiSecret: 'secret' });
}

describe('OPNSenseAPIClient redirect errors', () => {
  it('explains a redirect on GET, with the target', async () => {
    get.mockResolvedValueOnce(redirect);
    const call = client().get('/core/firmware/status');
    await expect(call).rejects.toBeInstanceOf(OPNSenseAPIError);
    get.mockResolvedValueOnce(redirect);
    await expect(client().get('/core/firmware/status')).rejects.toThrow(
      /HTTP 301 \(redirect to https:\/\/192\.0\.2\.1\/api\/core\/firmware\/status\).*does not follow redirects/s);
  });

  it('explains a redirect on POST', async () => {
    post.mockResolvedValueOnce({ ...redirect, status: 308, statusText: 'Permanent Redirect' });
    await expect(client().post('/core/firmware/check', {})).rejects.toThrow(/HTTP 308 \(redirect to https:/);
  });

  it('explains a redirect on a binary download', async () => {
    get.mockResolvedValueOnce({ ...redirect, data: Buffer.alloc(0) });
    await expect(client().getBinary('/diagnostics/packet_capture/download/x')).rejects.toThrow(/HTTP 301 \(redirect to https:/);
  });

  it('keeps the plain message for other errors', async () => {
    get.mockResolvedValueOnce({ status: 500, statusText: 'Internal Server Error', headers: {}, data: '' });
    await expect(client().get('/core/firmware/status')).rejects.toThrow('API error: 500 Internal Server Error');
  });
});
