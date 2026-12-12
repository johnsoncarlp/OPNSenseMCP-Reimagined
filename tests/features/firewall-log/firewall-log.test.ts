// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { FirewallLogResource } from '../../../src/resources/diagnostics/firewall-log.js';

const line = (o: Record<string, string>) => ({
  __timestamp__: '2026-12-08T13:03:29-07:00', action: 'pass', interface: 'vlan0.200', dir: 'in',
  protoname: 'udp', ipversion: '4', src: '192.0.2.10', srcport: '5000', dst: '198.51.100.1',
  dstport: '53', label: 'allow IoT DNS', rid: 'abc', reason: 'match', ...o,
});

function fakeClient(log: any[], names: any = { 'vlan0.200': 'IoT', igc0: 'WAN' }, states: any = {}) {
  return {
    get: jest.fn(async (path: string) => {
      if (path.startsWith('/diagnostics/firewall/log')) return log;
      if (path === '/diagnostics/interface/getInterfaceNames') return names;
      throw new Error('unexpected ' + path);
    }),
    post: jest.fn(async () => states),
  };
}

describe('getLog', () => {
  const log = [
    line({}),
    line({ action: 'block', label: 'Default deny / state violation rule', dst: '203.0.113.5', dstport: '443', protoname: 'tcp' }),
    line({ interface: 'igc0', src: '203.0.113.9', dst: '192.0.2.1', dstport: '22', action: 'block', label: 'Default deny' }),
  ];

  it('passes only `limit` to the API, clamped', async () => {
    const c = fakeClient(log);
    await new FirewallLogResource(c as any).getLog({ limit: 999999 });
    expect(c.get).toHaveBeenCalledWith('/diagnostics/firewall/log?limit=5000');
    await new FirewallLogResource(c as any).getLog();
    expect(c.get).toHaveBeenCalledWith('/diagnostics/firewall/log?limit=500');
  });

  it('maps fields and resolves interface descriptions', async () => {
    const { scanned, entries } = await new FirewallLogResource(fakeClient(log) as any).getLog();
    expect(scanned).toBe(3);
    expect(entries[0]).toMatchObject({ interface: 'vlan0.200', interfaceName: 'IoT', rule: 'allow IoT DNS', dstPort: '53' });
  });

  it('filters client-side by action, interface name, host, port and rule text', async () => {
    const r = new FirewallLogResource(fakeClient(log) as any);
    expect((await r.getLog({ action: 'block' })).entries).toHaveLength(2);
    expect((await r.getLog({ action: 'block', interface: 'iot' })).entries).toHaveLength(1);
    expect((await r.getLog({ interface: 'igc0' })).entries).toHaveLength(1);
    expect((await r.getLog({ host: '192.0.2.10' })).entries).toHaveLength(2);
    expect((await r.getLog({ port: '22' })).entries).toHaveLength(1);
    expect((await r.getLog({ rule: 'default deny' })).entries).toHaveLength(2);
  });

  it('still works when interface names cannot be read', async () => {
    const c = fakeClient(log);
    c.get.mockImplementation(async (p: string) => {
      if (p.startsWith('/diagnostics/firewall/log')) return log;
      throw new Error('403');
    });
    const { entries } = await new FirewallLogResource(c as any).getLog({ interface: 'vlan0.200' });
    expect(entries).toHaveLength(2);
    expect(entries[0].interfaceName).toBeUndefined();
  });
});

describe('queryStates', () => {
  it('posts a bootgrid query with search phrase and rule id', async () => {
    const c = fakeClient([], {}, { rows: [{ proto: 'tcp' }], total: 1310 });
    const res = await new FirewallLogResource(c as any).queryStates({ search: '192.0.2.10', ruleId: 'abc', limit: 20 });
    expect(c.post).toHaveBeenCalledWith('/diagnostics/firewall/query_states', {
      current: 1, rowCount: 20, searchPhrase: '192.0.2.10', ruleid: 'abc',
    });
    expect(res).toEqual({ total: 1310, rows: [{ proto: 'tcp' }] });
  });
});
