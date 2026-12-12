// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import InterfaceConfigResource from '../../../src/resources/network/interfaces.js';

const row = {
  device: 'vlan0.200', identifier: 'opt3', description: 'IoT', enabled: true, status: 'up',
  media: 'Ethernet autoselect', gateways: [],
  config: { if: 'vlan0.200', descr: 'IoT', ipaddr: '192.0.2.254', subnet: '24', ipaddrv6: '2001:db8::1', subnetv6: '64', identifier: 'opt3' },
};

describe('interface overview', () => {
  it('maps an interfaces_info row', () => {
    expect(InterfaceConfigResource.fromInterfacesInfo(row)).toEqual({
      name: 'IoT', device: 'vlan0.200', identifier: 'opt3', status: 'up',
      ipaddr: '192.0.2.254', subnet: '24', gateway: undefined,
      ipaddr6: '2001:db8::1', subnet6: '64', media: 'Ethernet autoselect',
    });
  });

  it('prefers the live address over a config mode like dhcp', () => {
    const wan = { ...row, device: 'igc0', addr4: '203.0.113.7/22', addr6: '', config: { ipaddr: 'dhcp', ipaddrv6: 'dhcp6' } };
    expect(InterfaceConfigResource.fromInterfacesInfo(wan)).toMatchObject({ ipaddr: '203.0.113.7', subnet: '22', ipaddr6: 'dhcp6' });
  });

  it('reads interfaces/overview/interfaces_info and never the removed overview/list', async () => {
    const client = { get: jest.fn(async () => ({ rows: [row], total: 1 })) };
    const list = await new InterfaceConfigResource(client as any).listOverview();
    expect(list).toHaveLength(1);
    expect(client.get).toHaveBeenCalledWith('/interfaces/overview/interfaces_info');
    expect(client.get.mock.calls.map(c => c[0])).not.toContain('/interfaces/overview/list');
  });

  it('falls back to the diagnostics endpoints before 24.1', async () => {
    const client = { get: jest.fn(async (p: string) => {
      if (p === '/interfaces/overview/interfaces_info') throw new Error('Endpoint not found');
      if (p === '/diagnostics/interface/getInterfaceNames') return { em0: 'LAN' };
      return {};
    }) };
    const list = await new InterfaceConfigResource(client as any).listOverview();
    expect(list.map(i => i.name)).toEqual(['LAN']);
  });
});
