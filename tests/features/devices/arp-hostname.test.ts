// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// OPNsense names ARP entries from ISC DHCP leases only, unless it is asked to resolve them (#271).
import { describe, it, expect } from '@jest/globals';
import devices from '../../../src/features/devices.js';
import { featureHarness, type ApiReplies } from '../../helpers/feature-harness.js';

const table = (hostname: string) => [{ ip: '192.0.2.10', mac: '02:00:00:00:00:10', intf: 'igc3', intf_description: 'LAN', permanent: false, hostname }];
const named = (body: any) => ({ rows: table(body?.resolve === 'yes' ? 'printer.example.net' : '') });
const harness = (api: ApiReplies = { 'GET /diagnostics/interface/search_arp': named }) => featureHarness(devices, { api });

describe('find_arp_by_hostname', () => {
  it('finds a host by its name in DNS', async () => {
    const text = await harness().text('find_arp_by_hostname', { pattern: 'PRINTER' });
    expect(text).toContain('192.0.2.10');
    expect(text).toContain('printer.example.net');
  });

  it('says so when no name matches', async () => {
    expect(await harness().text('find_arp_by_hostname', { pattern: 'scanner' })).toMatch(/No ARP entries found/);
  });

  it('resolves names over the older endpoint too', async () => {
    const fw = harness({ 'GET /diagnostics/interface/get_arp?resolve=yes': table('printer.example.net') });
    expect(await fw.text('find_arp_by_hostname', { pattern: 'printer' })).toContain('192.0.2.10');
  });

  it('does not make the other ARP tools wait for DNS', async () => {
    const fw = harness();
    await fw.text('list_arp_entries');
    expect(fw.requests.map(r => r.body?.resolve)).toEqual([undefined]);
  });
});
