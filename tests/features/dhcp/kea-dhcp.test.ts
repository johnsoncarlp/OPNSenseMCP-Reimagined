// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { KeaDhcpResource, cidrContains } from '../../../src/resources/services/dhcp/kea.js';

const SUB_IOT = { uuid: 'sub-iot', subnet: '192.0.2.0/24', description: 'IoT', pools: '192.0.2.100-192.0.2.199', 'option_data.routers': '192.0.2.1' };
const SUB_LAN = { uuid: 'sub-lan', subnet: '198.51.100.0/24', description: '', pools: '' };
const RES = { uuid: 'res-1', subnet: 'sub-iot', '%subnet': '192.0.2.0/24', ip_address: '192.0.2.62', hw_address: '00:00:5E:00:53:01', hostname: 'phone', description: 'Phone' };

function fakeClient(overrides: Record<string, any> = {}) {
  return {
    get search() { return this.post; },
    post: jest.fn(async (p: string) => {
      if (p in overrides) return overrides[p];
      if (p === '/kea/dhcpv4/searchSubnet') return { rows: [SUB_IOT, SUB_LAN] };
      if (p === '/kea/dhcpv4/searchReservation') return { rows: [RES] };
      if (p === '/kea/dhcpv4/addReservation') return { result: 'saved', uuid: 'new' };
      if (p.startsWith('/kea/dhcpv4/delReservation/')) return { result: 'deleted' };
      if (p === '/kea/service/reconfigure') return { status: 'ok' };
      throw new Error('unexpected ' + p);
    }),
  };
}
const calls = (c: ReturnType<typeof fakeClient>, prefix: string) => c.post.mock.calls.filter(([p]) => p.startsWith(prefix));

describe('KeaDhcpResource reads', () => {
  it('lists subnets with pools split', async () => {
    const [iot] = await new KeaDhcpResource(fakeClient() as any).listSubnets();
    expect(iot).toEqual({ uuid: 'sub-iot', subnet: '192.0.2.0/24', description: 'IoT', pools: ['192.0.2.100-192.0.2.199'], routers: '192.0.2.1', dnsServers: undefined });
  });

  it('lists reservations, filterable by subnet uuid or CIDR', async () => {
    const r = new KeaDhcpResource(fakeClient() as any);
    expect(await r.listReservations()).toEqual([{ uuid: 'res-1', subnetUuid: 'sub-iot', subnet: '192.0.2.0/24', ip: '192.0.2.62', mac: '00:00:5E:00:53:01', hostname: 'phone', description: 'Phone' }]);
    expect(await r.listReservations('', '192.0.2.0/24')).toHaveLength(1);
    expect(await r.listReservations('', 'sub-lan')).toHaveLength(0);
  });
});

describe('createReservation', () => {
  it('picks the subnet containing the IP, normalises the MAC, then applies', async () => {
    const c = fakeClient();
    const out = await new KeaDhcpResource(c as any).createReservation({ ip: '192.0.2.70', mac: 'AA-BB-CC-DD-EE-FF', hostname: 'cam' });
    expect(out).toEqual({ uuid: 'new', subnet: '192.0.2.0/24' });
    expect(calls(c, '/kea/dhcpv4/addReservation')[0][1]).toEqual({
      reservation: { subnet: 'sub-iot', ip_address: '192.0.2.70', hw_address: 'aa:bb:cc:dd:ee:ff', hostname: 'cam', description: '' },
    });
    expect(calls(c, '/kea/service/reconfigure')).toHaveLength(1);
  });

  it('refuses an IP or MAC that is already reserved in that subnet', async () => {
    const r = new KeaDhcpResource(fakeClient() as any);
    await expect(r.createReservation({ ip: '192.0.2.62', mac: 'aa:bb:cc:dd:ee:ff' })).rejects.toThrow(/IP 192.0.2.62.*phone/);
    await expect(r.createReservation({ ip: '192.0.2.71', mac: '00:00:5e:00:53:01' })).rejects.toThrow(/MAC/);
  });

  it('rejects an IP outside every subnet, or outside the named one', async () => {
    const r = new KeaDhcpResource(fakeClient() as any);
    await expect(r.createReservation({ ip: '203.0.113.5', mac: 'aa:bb:cc:dd:ee:ff' })).rejects.toThrow(/No Kea subnet contains/);
    await expect(r.createReservation({ ip: '192.0.2.5', mac: 'aa:bb:cc:dd:ee:ff', subnet: 'sub-lan' })).rejects.toThrow(/not inside/);
  });

  it('rejects malformed input before calling the API', async () => {
    const c = fakeClient();
    const r = new KeaDhcpResource(c as any);
    await expect(r.createReservation({ ip: '192.0.2.300', mac: 'aa:bb:cc:dd:ee:ff' })).rejects.toThrow(/IPv4/);
    await expect(r.createReservation({ ip: '192.0.2.3', mac: 'not-a-mac' })).rejects.toThrow(/MAC/);
    expect(c.post).not.toHaveBeenCalled();
  });

  it('reports a dry run instead of a uuid', async () => {
    const c = fakeClient({ '/kea/dhcpv4/addReservation': { result: 'dry-run', dryRun: true }, '/kea/service/reconfigure': { dryRun: true } });
    expect(await new KeaDhcpResource(c as any).createReservation({ ip: '192.0.2.70', mac: 'aabbccddeeff' }))
      .toEqual({ subnet: '192.0.2.0/24', dryRun: true });
  });
});

describe('deleteReservation', () => {
  it.each(['res-1', '192.0.2.62', '00-00-5e-00-53-01'])('finds the reservation by %s', async (m) => {
    const c = fakeClient();
    const out = await new KeaDhcpResource(c as any).deleteReservation(m);
    expect(out.deleted.uuid).toBe('res-1');
    expect(calls(c, '/kea/dhcpv4/delReservation/res-1')).toHaveLength(1);
    expect(calls(c, '/kea/service/reconfigure')).toHaveLength(1);
  });

  it('refuses an ambiguous match', async () => {
    const c = fakeClient({ '/kea/dhcpv4/searchReservation': { rows: [RES, { ...RES, uuid: 'res-2', subnet: 'sub-lan', '%subnet': '198.51.100.0/24' }] } });
    await expect(new KeaDhcpResource(c as any).deleteReservation('192.0.2.62')).rejects.toThrow(/matches 2/);
    expect(calls(c, '/kea/dhcpv4/delReservation/')).toHaveLength(0);
  });
});

describe('normalizeMac', () => {
  it.each([
    ['AA:BB:CC:DD:EE:FF', 'aa:bb:cc:dd:ee:ff'],
    ['aa-bb-cc-dd-ee-ff', 'aa:bb:cc:dd:ee:ff'],
    ['aabb.ccdd.eeff', 'aa:bb:cc:dd:ee:ff'],
    ['aabbccddeeff', 'aa:bb:cc:dd:ee:ff'],
  ])('normalises %s', (input, out) => {
    expect(KeaDhcpResource.normalizeMac(input)).toBe(out);
  });

  it.each(['192.0.2.100', 'aa:bb:cc:dd:ee', 'zz:bb:cc:dd:ee:ff', 'aa:bb-cc:dd:ee:ff:00:11'])('rejects %s', (input) => {
    expect(KeaDhcpResource.normalizeMac(input)).toBeNull();
  });
});

describe('cidrContains', () => {
  it('handles prefixes', () => {
    expect(cidrContains('192.0.2.0/24', '192.0.2.255')).toBe(true);
    expect(cidrContains('192.0.2.0/24', '192.0.3.0')).toBe(false);
    expect(cidrContains('10.0.0.0/8', '10.255.1.1')).toBe(true);
    expect(cidrContains('0.0.0.0/0', '8.8.8.8')).toBe(true);
    expect(cidrContains('bad', '1.2.3.4')).toBe(false);
  });
});

it('says when a reservation is saved but not applied (#262)', async () => {
  const c = fakeClient({ '/kea/service/reconfigure': { status: 'failed', status_msg: 'Service "kea" failed to restart.' } });
  await expect(new KeaDhcpResource(c as any).deleteReservation('192.0.2.62')).rejects.toThrow(/saved, but OPNsense did not apply it: Service "kea"/);
});
