// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * The OPNsense API never answers with a redirect, so the client must not
 * follow one: axios would resend the Basic-auth API key and secret to the
 * redirect target.
 */
import { describe, it, expect, jest } from '@jest/globals';

const create = jest.fn((_config: any) => ({
  get: jest.fn(),
  post: jest.fn(),
  interceptors: {
    request: { use: jest.fn() },
    response: { use: jest.fn() },
  },
}));

jest.unstable_mockModule('axios', () => ({ default: { create } }));

const { OPNSenseAPIClient } = await import('../../src/api/client.js');

describe('OPNSenseAPIClient redirects', () => {
  it('creates its axios instance with maxRedirects: 0', () => {
    new OPNSenseAPIClient({ host: 'https://192.0.2.1', apiKey: 'key', apiSecret: 'secret' });
    expect(create).toHaveBeenCalledTimes(1);
    expect(create.mock.calls[0][0]).toMatchObject({ maxRedirects: 0 });
  });
});
