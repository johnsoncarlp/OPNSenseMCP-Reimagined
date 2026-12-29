// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { KeaDhcpResource } from '../../../src/resources/services/dhcp/kea.js';

describe('Kea leases', () => {
  it('maps Kea lease rows and filters by interface identifier or description', async () => {
    const post = jest.fn(async () => ({ rows: [
      { address: '192.0.2.5', hwaddr: 'aa:bb:cc:00:00:01', hostname: 'cam', if: 'vlan0.55', if_name: 'opt7', if_descr: 'Cameras', expire: 1800000000, state: 0, is_reserved: ['x'] },
      { address: '192.0.2.6', hwaddr: 'aa:bb:cc:00:00:02', hostname: 'tv', if: 'vlan0.20', if_name: 'opt3', if_descr: 'IoT', expire: 0, state: 2, is_reserved: [] },
    ] }));
    const kea = new KeaDhcpResource({ post, search: post } as any);
    const all = await kea.listLeases();
    expect(all[0]).toMatchObject({ interface: 'Cameras', reserved: true, state: 'active' });
    expect(all[1]).toMatchObject({ reserved: false, state: 'expired-reclaimed', expires: null });
    expect((await kea.listLeases({ interface: 'opt7' })).map(l => l.hostname)).toEqual(['cam']);
    expect((await kea.listLeases({ interface: 'iot' })).map(l => l.hostname)).toEqual(['tv']);
  });
});
