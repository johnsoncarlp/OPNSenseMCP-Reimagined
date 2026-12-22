// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

/**
 * Unit tests for testConnection()'s status reporting.
 *
 * The server's startup probe hits GET /core/firmware/info, which OPNsense
 * gates behind `page-system-firmware-manualupdate`. A least-privilege API key
 * gets 403 there even though its credentials are entirely valid, so callers
 * need the status code to tell that apart from bad credentials (401) or an
 * unreachable host (no status at all). See issue #99.
 */
import { describe, it, expect, jest, beforeEach } from '@jest/globals';

const mockAxiosInstance = {
  get: jest.fn(),
  post: jest.fn(),
  put: jest.fn(),
  delete: jest.fn(),
  interceptors: {
    request: { use: jest.fn() },
    response: { use: jest.fn() },
  },
};

jest.unstable_mockModule('axios', () => ({
  default: { create: jest.fn(() => mockAxiosInstance) },
}));

// ESM: import the code under test after registering the mock.
const { OPNSenseAPIClient } = await import('../../src/api/client.js');

const baseConfig = () => ({
  host: 'https://opnsense.example.test',
  apiKey: 'key',
  apiSecret: 'secret',
});

beforeEach(() => {
  jest.clearAllMocks();
});

describe('testConnection status reporting (issue #99)', () => {
  it('reports statusCode 403 when the probe endpoint is privilege-denied', async () => {
    mockAxiosInstance.get.mockResolvedValue({
      status: 403,
      statusText: 'Forbidden',
      data: { status: 403, message: 'Forbidden' },
    });

    const result = await new OPNSenseAPIClient(baseConfig()).testConnection();

    expect(result.success).toBe(false);
    // Without this the server cannot distinguish a scoped key from a broken one.
    expect(result.statusCode).toBe(403);
  });

  it('reports statusCode 401 for genuinely bad credentials', async () => {
    mockAxiosInstance.get.mockResolvedValue({
      status: 401,
      statusText: 'Unauthorized',
      data: { status: 401 },
    });

    const result = await new OPNSenseAPIClient(baseConfig()).testConnection();

    expect(result.success).toBe(false);
    expect(result.statusCode).toBe(401);
  });

  it('leaves statusCode undefined when the host is unreachable', async () => {
    mockAxiosInstance.get.mockRejectedValue(new Error('connect ECONNREFUSED'));

    const result = await new OPNSenseAPIClient(baseConfig()).testConnection();

    expect(result.success).toBe(false);
    expect(result.statusCode).toBeUndefined();
    expect(result.error).toMatch(/ECONNREFUSED/);
  });

  it('still reports version and product on a successful probe', async () => {
    mockAxiosInstance.get.mockResolvedValue({
      status: 200,
      statusText: 'OK',
      data: { product_version: '26.7.3', product_name: 'OPNsense' },
    });

    const result = await new OPNSenseAPIClient(baseConfig()).testConnection();

    expect(result).toMatchObject({
      success: true,
      version: '26.7.3',
      product: 'OPNsense',
    });
  });
});

describe('probe policy: which failures are fatal (issue #99)', () => {
  it('treats a 403 as non-fatal, so a least-privilege key still starts', async () => {
    const { isProbeDeniedByPrivilege } = await import('../../src/utils/connection-probe.js');

    expect(isProbeDeniedByPrivilege({ success: false, statusCode: 403 })).toBe(true);
  });

  it('keeps bad credentials fatal', async () => {
    const { isProbeDeniedByPrivilege } = await import('../../src/utils/connection-probe.js');

    expect(isProbeDeniedByPrivilege({ success: false, statusCode: 401 })).toBe(false);
  });

  it('keeps an unreachable or non-OPNsense host fatal', async () => {
    const { isProbeDeniedByPrivilege } = await import('../../src/utils/connection-probe.js');

    // No status at all: network error.
    expect(isProbeDeniedByPrivilege({ success: false })).toBe(false);
    // Wrong host answering: 404 on the probe endpoint.
    expect(isProbeDeniedByPrivilege({ success: false, statusCode: 404 })).toBe(false);
    expect(isProbeDeniedByPrivilege({ success: false, statusCode: 500 })).toBe(false);
  });

  it('does not fire on a successful probe', async () => {
    const { isProbeDeniedByPrivilege } = await import('../../src/utils/connection-probe.js');

    expect(isProbeDeniedByPrivilege({ success: true })).toBe(false);
    expect(isProbeDeniedByPrivilege({ success: true, statusCode: 403 })).toBe(false);
  });
});

describe('OPNSenseAPIClient.detectVersion', () => {
  it('returns the version testConnection already read without another request', async () => {
    const client = new OPNSenseAPIClient(baseConfig());
    expect(await client.detectVersion('26.7.10p1')).toBe('26.7.10p1');
    expect(mockAxiosInstance.get).not.toHaveBeenCalled();
  });

  it('falls back to system_information when the firmware probe gave nothing', async () => {
    mockAxiosInstance.get.mockResolvedValueOnce(
      { status: 200, statusText: 'OK', data: { name: 'fw', versions: ['OPNsense 26.7.10p1-amd64', 'FreeBSD 14.3'] } }
    );
    const client = new OPNSenseAPIClient(baseConfig());
    expect(await client.detectVersion(undefined)).toBe('OPNsense 26.7.10p1-amd64');
    expect(mockAxiosInstance.get).toHaveBeenCalledWith(
      '/diagnostics/system/system_information', expect.anything()
    );
  });

  it('tries the 25.1 spelling, which is what "Lobby: Dashboard" allows there', async () => {
    mockAxiosInstance.get
      .mockResolvedValueOnce({ status: 403, statusText: 'Forbidden', data: {}, headers: {} })
      .mockResolvedValueOnce({ status: 200, statusText: 'OK', data: { versions: ['OPNsense 25.1.12-amd64'] } });
    const client = new OPNSenseAPIClient(baseConfig());
    expect(await client.detectVersion(undefined)).toBe('OPNsense 25.1.12-amd64');
    expect(mockAxiosInstance.get).toHaveBeenLastCalledWith('/diagnostics/system/systemInformation', expect.anything());
  });

  it('returns null when the fallback is denied too', async () => {
    mockAxiosInstance.get
      .mockResolvedValueOnce({ status: 403, statusText: 'Forbidden', data: {}, headers: {} })
      .mockResolvedValueOnce({ status: 403, statusText: 'Forbidden', data: {}, headers: {} });
    const client = new OPNSenseAPIClient(baseConfig());
    expect(await client.detectVersion(undefined)).toBeNull();
  });
});

describe('OPNSenseAPIClient.probeEndpoint', () => {
  it.each([
    [200, 'installed'],
    [404, 'absent'],
    [403, 'unknown'],
    [500, 'unknown'],
  ])('HTTP %i -> %s', async (status, state) => {
    mockAxiosInstance.get.mockResolvedValueOnce({ status, statusText: '', data: status === 200 ? { haproxy: {} } : {} });
    expect(await new OPNSenseAPIClient(baseConfig()).probeEndpoint('/haproxy/settings/get')).toBe(state);
  });

  it('treats a network error as unknown', async () => {
    mockAxiosInstance.get.mockRejectedValueOnce(new Error('ECONNRESET'));
    expect(await new OPNSenseAPIClient(baseConfig()).probeEndpoint('/haproxy/settings/get')).toBe('unknown');
  });
});
