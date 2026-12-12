// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * Id arguments are put into API paths. They must never let a narrow tool
 * reach another endpoint (URL parsing collapses `..`), nor let a write look
 * like a read to the safety-mode check. axios is mocked; nothing is sent.
 */
import { describe, it, expect, jest, beforeEach } from '@jest/globals';

const mockAxiosInstance = {
  get: jest.fn(),
  post: jest.fn(),
  put: jest.fn(),
  delete: jest.fn(),
  interceptors: { request: { use: jest.fn() }, response: { use: jest.fn() } },
};

jest.unstable_mockModule('axios', () => ({
  default: { create: jest.fn(() => mockAxiosInstance) },
}));

const { OPNSenseAPIClient } = await import('../../src/api/client.js');
const { FirewallRuleResource } = await import('../../src/resources/firewall/rule.js');
const { HAProxyResource } = await import('../../src/resources/services/haproxy/index.js');

const ok = (data: any) => ({ status: 200, statusText: 'OK', data, headers: {} });
const client = () => new OPNSenseAPIClient({ host: 'https://opnsense.example.test', apiKey: 'k', apiSecret: 's' });
const sent = () => [...mockAxiosInstance.get.mock.calls, ...mockAxiosInstance.post.mock.calls,
  ...mockAxiosInstance.put.mock.calls, ...mockAxiosInstance.delete.mock.calls].map(c => c[0]);

beforeEach(() => {
  jest.clearAllMocks();
  mockAxiosInstance.get.mockResolvedValue(ok({ rule: { description: 'x' } }));
  mockAxiosInstance.post.mockResolvedValue(ok({ result: 'saved' }));
});

const TRAVERSAL = '../../../core/firmware/upgrade';

describe('API client path check', () => {
  it.each([
    '/firewall/alias_util/list/../../../firewall/filter/delRule/x',
    '/haproxy/settings/setBackend/../../../core/firmware/upgrade',
    '/firewall/filter/getRule/%2e%2e/%2e%2e/x',
    '/firewall/filter/getRule/a%2Fb',
    '/firewall/filter/getRule/a\\b',
    '/firewall/filter/getRule/./x',
    '/firewall/filter/getRule/x#frag',
    '/firewall/filter/getRule/x y',
  ])('refuses %j for every method, before anything is sent', async (path) => {
    const c = client();
    await expect(c.get(path)).rejects.toThrow(/Refused API path/);
    await expect(c.post(path, {})).rejects.toThrow(/Refused API path/);
    await expect(c.put(path, {})).rejects.toThrow(/Refused API path/);
    await expect(c.delete(path)).rejects.toThrow(/Refused API path/);
    await expect(c.getBinary(path)).rejects.toThrow(/Refused API path/);
    expect(sent()).toEqual([]);
  });

  it('refuses in read-only mode too, where a search-looking prefix used to pass as a read', async () => {
    const c = new OPNSenseAPIClient({ host: 'https://opnsense.example.test', apiKey: 'k', apiSecret: 's', readOnly: true } as any);
    await expect(c.post('/firewall/alias/searchItem/../../../core/firmware/upgrade', {})).rejects.toThrow(/Refused API path/);
    expect(sent()).toEqual([]);
  });

  it('still sends ordinary paths, including dotted ids and query strings', async () => {
    const c = client();
    await c.get('/core/backup/download/this/config-1700000000.1234.xml');
    await c.get('/diagnostics/interface/getArp?resolve=no');
    expect(sent()).toEqual(['/core/backup/download/this/config-1700000000.1234.xml', '/diagnostics/interface/getArp?resolve=no']);
  });
});

describe('uuid arguments', () => {
  it('firewall rule get/update/delete refuse a non-UUID', async () => {
    const rules = new FirewallRuleResource(client());
    await expect(rules.get(TRAVERSAL)).rejects.toThrow(/UUID/);
    await expect(rules.update(TRAVERSAL, { description: 'x' })).rejects.toThrow(/UUID/);
    await expect(rules.delete(TRAVERSAL)).rejects.toThrow(/UUID/);
    expect(sent()).toEqual([]);
  });

  it('haproxy update/delete refuse a non-UUID (e.g. haproxy_backend_update into firmware upgrade)', async () => {
    const haproxy = new HAProxyResource(client());
    await expect(haproxy.updateBackend(TRAVERSAL, { name: 'x' } as any)).rejects.toThrow(/UUID/);
    await expect(haproxy.deleteBackend(TRAVERSAL)).rejects.toThrow(/UUID/);
    await expect(haproxy.getFrontend(TRAVERSAL)).rejects.toThrow(/UUID/);
    await expect(haproxy.deleteAction(TRAVERSAL)).rejects.toThrow(/UUID/);
    expect(sent()).toEqual([]);
  });

  it('a real UUID still goes through', async () => {
    const uuid = '0b5c6f2e-1d1a-4c3e-9f00-000000000001';
    await new FirewallRuleResource(client()).get(uuid);
    expect(sent()).toEqual([`/firewall/filter/getRule/${uuid}`]);
  });
});
