// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

/**
 * Unit tests for OPNSenseAPIClient's dry-run / read-only safety modes.
 *
 * These modes exist to stop an agent from making destructive changes to a
 * production router: OPNSENSE_READ_ONLY rejects every mutating request
 * before it is sent, OPNSENSE_DRY_RUN simulates it and logs what would have
 * happened. Both must hold even though GET requests are always allowed
 * through unmodified.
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
  default: {
    create: jest.fn(() => mockAxiosInstance),
  },
}));

// ESM: import the code under test after registering the mock.
const { OPNSenseAPIClient, OPNSenseAPIError } = await import('../../src/api/client.js');

function baseConfig(overrides: Partial<{ dryRun: boolean; readOnly: boolean }> = {}) {
  return {
    host: 'https://opnsense.example.test',
    apiKey: 'key',
    apiSecret: 'secret',
    ...overrides,
  };
}

function okResponse(data: any = { result: 'saved' }) {
  return { status: 200, statusText: 'OK', data, headers: {} };
}

beforeEach(() => {
  jest.clearAllMocks();
  mockAxiosInstance.get.mockResolvedValue(okResponse({ rows: [] }));
  mockAxiosInstance.post.mockResolvedValue(okResponse());
  mockAxiosInstance.put.mockResolvedValue(okResponse());
  mockAxiosInstance.delete.mockResolvedValue(okResponse());
});

describe('OPNSenseAPIClient normal mode (regression)', () => {
  it('sends POST/PUT/DELETE through axios when no safety mode is set', async () => {
    const client = new OPNSenseAPIClient(baseConfig());

    await client.post('/firewall/filter/addRule', { rule: { description: 'x' } });
    await client.put('/firewall/filter/setRule/uuid-1', { rule: {} });
    await client.delete('/firewall/filter/delRule/uuid-1');

    expect(mockAxiosInstance.post).toHaveBeenCalledTimes(1);
    expect(mockAxiosInstance.put).toHaveBeenCalledTimes(1);
    expect(mockAxiosInstance.delete).toHaveBeenCalledTimes(1);
  });

  it('reports isDryRun()/isReadOnly() as false', () => {
    const client = new OPNSenseAPIClient(baseConfig());
    expect(client.isDryRun()).toBe(false);
    expect(client.isReadOnly()).toBe(false);
  });
});

describe('OPNSenseAPIClient dry-run mode', () => {
  it('does not call axios for POST/PUT/DELETE and returns a synthetic dryRun response', async () => {
    const client = new OPNSenseAPIClient(baseConfig({ dryRun: true }));

    const postResult = await client.post('/firewall/filter/addRule', { rule: { description: 'nuke' } });
    const putResult = await client.put('/firewall/filter/setRule/uuid-1', { rule: {} });
    const delResult = await client.delete('/firewall/filter/delRule/uuid-1');

    expect(mockAxiosInstance.post).not.toHaveBeenCalled();
    expect(mockAxiosInstance.put).not.toHaveBeenCalled();
    expect(mockAxiosInstance.delete).not.toHaveBeenCalled();

    for (const result of [postResult, putResult, delResult] as any[]) {
      expect(result.dryRun).toBe(true);
      expect(result.result).toBe('dry-run');
    }
    expect(postResult.wouldSend).toEqual({
      method: 'POST',
      path: '/firewall/filter/addRule',
      data: { rule: { description: 'nuke' } },
    });
  });

  it('sends searches (GET) and the POST reads for real, since they only read', async () => {
    const client = new OPNSenseAPIClient(baseConfig({ dryRun: true }));
    mockAxiosInstance.get.mockResolvedValue(okResponse({ rows: [{ uuid: 'r1' }], total: 1 }));
    mockAxiosInstance.post.mockResolvedValue(okResponse({ rows: [] }));

    // searchFirewallRules() is a GET of firewall/filter/searchRule (#238).
    const rules = await client.searchFirewallRules();
    expect(mockAxiosInstance.get).toHaveBeenCalledTimes(1);
    expect((rules as any).dryRun).toBeUndefined();
    expect((rules as any).rows).toHaveLength(1);

    await client.post('/diagnostics/firewall/query_states', {});
    expect(mockAxiosInstance.post).toHaveBeenCalledTimes(1);
  });

  it('feeds a dryRun-flagged entry to the recorder instead of a silent no-op', async () => {
    const client = new OPNSenseAPIClient(baseConfig({ dryRun: true }));
    const recorder = jest.fn();
    client.setRecorder(recorder);

    await client.post('/interfaces/vlan_settings/addItem', { vlan: { tag: '99' } });

    expect(recorder).toHaveBeenCalledTimes(1);
    const call = recorder.mock.calls[0][0];
    expect(call.method).toBe('POST');
    expect(call.path).toBe('/interfaces/vlan_settings/addItem');
    expect(call.response.data.dryRun).toBe(true);
  });

  it('reports isDryRun() as true', () => {
    const client = new OPNSenseAPIClient(baseConfig({ dryRun: true }));
    expect(client.isDryRun()).toBe(true);
    expect(client.isReadOnly()).toBe(false);
  });
});

describe('OPNSenseAPIClient read-only mode', () => {
  it('rejects POST/PUT/DELETE without calling axios or simulating success', async () => {
    const client = new OPNSenseAPIClient(baseConfig({ readOnly: true }));

    await expect(client.post('/firewall/filter/addRule', { rule: {} })).rejects.toThrow(OPNSenseAPIError);
    await expect(client.put('/firewall/filter/setRule/uuid-1', { rule: {} })).rejects.toThrow(OPNSenseAPIError);
    await expect(client.delete('/firewall/filter/delRule/uuid-1')).rejects.toThrow(OPNSenseAPIError);

    expect(mockAxiosInstance.post).not.toHaveBeenCalled();
    expect(mockAxiosInstance.put).not.toHaveBeenCalled();
    expect(mockAxiosInstance.delete).not.toHaveBeenCalled();
  });

  it('still executes GET requests normally', async () => {
    const client = new OPNSenseAPIClient(baseConfig({ readOnly: true }));
    const data = await client.get('/core/firmware/info');
    expect(mockAxiosInstance.get).toHaveBeenCalledTimes(1);
    expect(data).toEqual({ rows: [] });
  });

  it('still sends the POST reads, and refuses a search sent as POST (#238)', async () => {
    const client = new OPNSenseAPIClient(baseConfig({ readOnly: true }));
    await client.post('/diagnostics/firewall/query_states', {});
    await client.post('/diagnostics/log/core/system', {});
    await expect(client.post('/firewall/filter/searchRule', { current: 1 })).rejects.toThrow(OPNSenseAPIError);
    await expect(client.post('/diagnostics/ping/start/x', {})).rejects.toThrow(OPNSenseAPIError);
    expect(mockAxiosInstance.post).toHaveBeenCalledTimes(2);
  });

  it('takes precedence over dryRun when both are set', async () => {
    const client = new OPNSenseAPIClient(baseConfig({ dryRun: true, readOnly: true }));
    await expect(client.post('/firewall/filter/addRule', { rule: {} })).rejects.toThrow(OPNSenseAPIError);
    expect(mockAxiosInstance.post).not.toHaveBeenCalled();
  });

  it('reports isReadOnly() as true', () => {
    const client = new OPNSenseAPIClient(baseConfig({ readOnly: true }));
    expect(client.isReadOnly()).toBe(true);
  });
});

describe('OPNSenseAPIClient.isPostRead (#238)', () => {
  it.each([
    '/diagnostics/firewall/query_states',
    '/diagnostics/firewall/queryStates',
    'api/firewall/alias_util/find_references',
    '/firewall/aliasUtil/findReferences',
    '/ipsec/sessions/search_phase2',
    '/unbound/diagnostics/test_blocklist',
    '/unbound/overview/search_queries',
    '/diagnostics/log/core/system',
    '/diagnostics/log/wireguard/wireguard',
  ])('treats %s as a read', (path) => {
    expect(OPNSenseAPIClient.isPostRead(path)).toBe(true);
  });

  it.each([
    // Searches are reads, but go out as GET: as a POST they are refused.
    '/firewall/filter/searchRule',
    '/kea/leases4/search',
    '/interfaces/overview/interfaces_info',
    '/firewall/alias_util/list/blink',
    // Jobs on the firewall: operator tools.
    '/diagnostics/ping/set',
    '/diagnostics/ping/start/0b1c',
    '/diagnostics/packet_capture/start/0b1c',
    '/core/firmware/check',
    // Changes.
    '/firewall/filter/apply',
    '/diagnostics/firewall/kill_states',
    '/diagnostics/firewall/query_states/x',
    '/firewall/alias_util/add/blink',
    '/diagnostics/log/core/system/clear',
    '/diagnostics/log/core/',
    '/core/service/restart',
  ])('does not treat %s as a POST read', (path) => {
    expect(OPNSenseAPIClient.isPostRead(path)).toBe(false);
  });
});

