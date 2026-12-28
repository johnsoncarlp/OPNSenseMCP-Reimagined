// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// In dry-run mode the client answers every write with a simulated response
// ({ dryRun: true }), without a uuid or `result: 'saved'`. Write methods
// must report the simulated change instead of treating that as a failure.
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

const { OPNSenseAPIClient, DRY_RUN_UUID } = await import('../../src/api/client.js');
const { FirewallRuleResource } = await import('../../src/resources/firewall/rule.js');
const { VlanResource } = await import('../../src/resources/vlan.js');
const { DnsBlocklistResource } = await import('../../src/resources/services/dns/blocklist.js');
const { HAProxyResource } = await import('../../src/resources/services/haproxy/index.js');
const { MonitResource } = await import('../../src/resources/services/monitoring/monit.js');
const { AcmeClientResource } = await import('../../src/resources/services/acme/client.js');

const UUID = '0b6c1a52-1f0e-4c38-9a1d-6f1e2d3c4b5a';
const ok = (data: unknown) => ({ status: 200, statusText: 'OK', data, headers: {} });

// GET answers, by path.
function getAnswer(url: string): unknown {
  if (url.includes('/unbound/settings/getDnsbl/')) return { blocklist: { enabled: '1', type: { atf: { value: 'Abuse.ch', selected: 1 }, ag: { value: 'AdGuard', selected: 1 } } } };
  if (url.includes('/haproxy/settings/getBackend/')) return { backend: { name: 'web', linkedServers: {} } };
  if (url.includes('/unbound/settings/get')) return { unbound: { dnsbl: { blocklist: {} } } };
  return { rows: [] };
}

let client: InstanceType<typeof OPNSenseAPIClient>;

beforeEach(() => {
  jest.clearAllMocks();
  mockAxiosInstance.get.mockImplementation(async (url: unknown) => ok(getAnswer(String(url))));
  // Only search POSTs (reads) reach axios in dry-run mode.
  mockAxiosInstance.post.mockImplementation(async () => ok({ rows: [] }));
  client = new OPNSenseAPIClient({ host: 'https://192.0.2.1', apiKey: 'k', apiSecret: 's', dryRun: true });
});

function writesSent(): string[] {
  return mockAxiosInstance.post.mock.calls.map(c => String(c[0])).filter(p => !/\/search/i.test(p));
}

describe('write methods in dry-run mode', () => {
  it('firewall rule delete', async () => {
    await expect(new FirewallRuleResource(client).delete(UUID)).resolves.toBe(true);
  });

  it('VLAN create', async () => {
    await expect(new VlanResource(client).create({ if: 'igb1', tag: '100', descr: 'test' } as any))
      .resolves.toEqual({ uuid: DRY_RUN_UUID, success: true });
  });

  it('DNS blocklist: block a domain, add/remove/update DNSBL lists', async () => {
    const dns = new DnsBlocklistResource(client);
    await expect(dns.blockDomain('ads.example.net')).resolves.toEqual({ uuid: DRY_RUN_UUID });
    await expect(dns.removeDnsblSubscription('atf', UUID)).resolves.toMatchObject({ deleted: false });
    await expect(dns.updateDnsblSubscription(UUID, { enabled: false })).resolves.toMatchObject({ uuid: UUID });
  });

  it('HAProxy backend create/update/delete and service control', async () => {
    const ha = new HAProxyResource(client);
    await expect(ha.createBackend({ name: 'web', mode: 'http', balance: 'roundrobin', servers: [] })).resolves.toEqual({ uuid: DRY_RUN_UUID });
    await expect(ha.updateBackend(UUID, { description: 'x' })).resolves.toBe(true);
    await expect(ha.deleteBackend(UUID)).resolves.toBe(true);
    await expect(ha.controlService('reload')).resolves.toBe(true);
  });

  it('Monit service add/delete', async () => {
    const monit = new MonitResource(client);
    await expect(monit.addService({ name: 'web', type: 'host', address: '192.0.2.10' })).resolves.toEqual({ uuid: DRY_RUN_UUID });
    await expect(monit.deleteService(UUID)).resolves.toBeUndefined();
  });

  it('ACME action add/delete', async () => {
    const acme = new AcmeClientResource(client);
    await expect(acme.addAction({ name: 'restart', type: 'configd_restart_gui' })).resolves.toEqual({ uuid: DRY_RUN_UUID });
    await expect(acme.deleteAction(UUID)).resolves.toBeUndefined();
  });

  it('sent no write to the firewall', async () => {
    await new FirewallRuleResource(client).delete(UUID);
    await new HAProxyResource(client).deleteBackend(UUID);
    expect(writesSent()).toEqual([]);
  });
});
