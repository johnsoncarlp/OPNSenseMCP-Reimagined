// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { DhcpLeaseResource } from '../../../src/resources/services/dhcp/leases.js';

const notFound = () => Object.assign(new Error('Request failed with status code 404'), { response: { status: 404 } });

describe('DhcpLeaseResource.listLeases', () => {
  it('merges Kea and dnsmasq leases and skips a server that is not installed', async () => {
    const post = jest.fn(async (path: string) => {
      if (path.startsWith('/dhcpv4/')) throw notFound();
      if (path === '/kea/leases4/search') return { rows: [
        { address: '192.0.2.5', hwaddr: 'aa:bb:cc:00:00:01', hostname: 'cam', if: 'opt7', if_descr: 'Cameras', expire: 1800000000, state: 0 },
      ] };
      return { rows: [
        { address: '198.51.100.9', hwaddr: 'aa:bb:cc:00:00:09', hostname: 'laptop', if: 'lan', if_descr: 'LAN', expire: 1800000000 },
        { address: '192.0.2.5', hwaddr: 'AA:BB:CC:00:00:01', hostname: 'cam', if: 'opt7' },
      ] };
    });
    const r = new DhcpLeaseResource({ post, search: post } as any);
    const leases = await r.listLeases();
    expect(leases.map(l => [l.hostname, l.type])).toEqual([['cam', 'kea'], ['laptop', 'dnsmasq']]);
    expect(leases[0]).toMatchObject({ if: 'opt7', interface: 'Cameras', state: 'active' });
    expect((await r.findByHostname('lap')).map(l => l.address)).toEqual(['198.51.100.9']);
    expect((await r.getInterfaceLeases('cameras')).map(l => l.hostname)).toEqual(['cam']);
  });

  it('still reads ISC leases where ISC DHCP is installed', async () => {
    const post = jest.fn(async (path: string) => {
      if (path.startsWith('/dhcpv4/')) return { rows: [{ address: '203.0.113.4', mac: 'aa:bb:cc:00:00:04', hostname: 'old', if: 'lan' }] };
      throw notFound();
    });
    const leases = await new DhcpLeaseResource({ post, search: post } as any).listLeases();
    expect(leases).toHaveLength(1);
    expect(leases[0]).toMatchObject({ hwaddr: 'aa:bb:cc:00:00:04', type: 'isc' });
  });
});
