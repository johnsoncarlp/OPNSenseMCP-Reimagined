// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// find_arp_by_interface only knew device names, and answered "none" for "lan".
import { describe, it, expect } from '@jest/globals';
import devices from '../../../src/features/devices.js';
import interfaces from '../../../src/features/interfaces.js';
import { featureHarness, type HarnessOptions } from '../../helpers/feature-harness.js';

const arp = (ip: string, intf: string, name: string) => ({ ip, mac: '02:00:00:00:00:01', intf, intf_description: name, permanent: false, hostname: '' });
const harness = (opts: HarnessOptions = {}) => featureHarness(devices, { ...opts, api: {
  'GET /diagnostics/interface/search_arp': { rows: [arp('192.0.2.1', 'igc3', 'LAN'), arp('192.0.2.2', 'vlan0.20', 'Guest net')] },
  'GET /diagnostics/interface/get_interface_names': { igc3: 'LAN', 'vlan0.20': 'Guest net', igc0: 'WAN' },
  'GET /interfaces/overview/interfacesInfo': { rows: [{ identifier: 'lan', device: 'igc3', description: 'LAN' }, { identifier: 'opt1', device: 'vlan0.20', description: 'Guest net' }, { identifier: 'wan', device: 'igc0', description: 'WAN' }] },
} });
const find = (name: string, opts?: HarnessOptions) => harness(opts).text('find_arp_by_interface', { interface: name });

describe('find_arp_by_interface', () => {
  it.each(['igc3', 'lan', 'LAN'])('finds the entries of %s', async name => {
    const text = await find(name);
    expect(text).toContain('192.0.2.1');
    expect(text).not.toContain('192.0.2.2');
  });

  it.each(['vlan0.20', 'guest NET', 'opt1'])('finds the entries of %s, a VLAN', async name => {
    expect(await find(name)).toContain('192.0.2.2');
  });

  it('says there are none only for an interface that exists', async () => {
    expect(await find('wan')).toMatch(/No ARP entries found/);
    expect(await find('lann')).toMatch(/There is no interface "lann"\. Known: lan \(igc3, LAN\), opt1 \(vlan0\.20, Guest net\)/);
  });

  it('says why an identifier cannot be looked up without the privilege for it', async () => {
    const allowed = /^\/diagnostics\/interface\//;
    expect(await find('opt1', { allowed })).toMatch(/on "opt1", and whether that interface exists could not be checked\. Known: igc3 \(LAN\).*Status: Interfaces/);
    expect(await find('LAN', { allowed })).toContain('192.0.2.1');
  });

  it('works with only the devices privileges, which do not cover the interface names (#217)', async () => {
    const allowed = /^\/(diagnostics\/interface\/search_arp|interfaces\/overview)/;
    expect(await find('opt1', { allowed })).toContain('192.0.2.2');
    expect(await find('wan', { allowed })).toMatch(/No ARP entries found/);
    expect(await find('lann', { allowed })).toMatch(/whether that interface exists could not be checked\. Known: lan \(igc3, LAN\), opt1 \(vlan0\.20, Guest net\), wan .*Live View/);
  });
});

describe('get_interfaces', () => {
  it('lists the interfaces of a firewall without any VLAN', async () => {
    const fw = featureHarness(interfaces, { api: { 'GET /interfaces/vlan_settings/getItem': { vlan: { if: { igc0: { value: 'igc0 (02:00:00:00:00:02) [WAN]', selected: 1 } } } } } });
    expect(JSON.parse(await fw.text('get_interfaces'))).toEqual({ igc0: { value: 'igc0 (02:00:00:00:00:02) [WAN]' } });
  });

  it('reports an answer without interfaces instead of "none"', async () => {
    const fw = featureHarness(interfaces, { api: { 'GET /interfaces/vlan_settings/getItem': [] } });
    expect(await fw.text('get_interfaces')).toMatch(/did not return its interfaces/);
  });
});

describe('find_arp_by_ip', () => {
  const find = (ipPattern: string) => featureHarness(devices, { api: { 'GET /diagnostics/interface/search_arp': { rows: [
    arp('192.0.2.1', 'igc3', 'LAN'), arp('192.0.2.200', 'igc3', 'LAN'), arp('192.168.7.5', 'igc3', 'LAN')] } } }).text('find_arp_by_ip', { ipPattern });

  it('matches any prefix length (#263)', async () => {
    const small = await find('192.0.2.0/28');
    expect(small).toMatch(/192\.0\.2\.1\b/);
    expect(small).not.toMatch(/192\.0\.2\.200|192\.168\.7\.5/);
    expect(await find('192.0.2.0/24')).toContain('192.0.2.200');
    expect(await find('192.0.2.0/99')).toMatch(/must be an IP address or a CIDR/);
  });
});
