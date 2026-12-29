// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { it, expect } from '@jest/globals';
import devices from '../../../src/features/devices.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const host = (ip: string, lastSeen: string, iface = 'LAN') => ({ interface_name: iface, ether_address: '02:00:00:00:00:0a', ip_address: ip, organization_name: '', first_seen: '2026-12-01T00:00:00Z', last_seen: lastSeen });
const rows = [host('192.0.2.5', '2026-12-20T00:00:00Z'), host('2001:db8::5', '2026-12-21T00:00:00Z'), host('198.51.100.5', '2026-12-19T00:00:00Z', 'DMZ')];
const api = { 'GET /hostdiscovery/service/search': { rows } };

it('list_discovered_hosts sorts by last seen and filters on interface', async () => {
  const fw = featureHarness(devices, { readOnly: true, api });
  const r = JSON.parse(await fw.text('list_discovered_hosts', { interface: 'lan', limit: 1 }));
  expect(r).toMatchObject({ total: 2, hosts: [{ ip: '2001:db8::5', mac: '02:00:00:00:00:0a' }] });
  const empty = featureHarness(devices, { api: { 'GET /hostdiscovery/service/search': { rows: [] } } });
  expect(JSON.parse(await empty.text('list_discovered_hosts')).note).toMatch(/may be off/);
});

it('find_device_by_mac falls back on host discovery when there is no lease', async () => {
  const leases = { 'GET /kea/leases4/search': { rows: [] }, 'GET /kea/leases4/search': { rows: [] } };
  const fw = featureHarness(devices, { api: { ...api, ...leases, 'GET /dhcpv4/leases/searchLease': { rows: [] }, 'GET /dhcpv4/leases/searchLease': { rows: [] } } });
  expect(await fw.text('find_device_by_mac', { mac: '02-00-00-00-00-0A' })).toMatch(/192\.0\.2\.5 .* on LAN, no DHCP lease/);
});

const noLease = { 'GET /kea/leases4/search': { rows: [] }, 'GET /kea/leases4/search': { rows: [] }, 'GET /dhcpv4/leases/searchLease': { rows: [] }, 'GET /dhcpv4/leases/searchLease': { rows: [] } };

it('find_device_by_mac finds a host past the first 5000, and says when host discovery failed (#218)', async () => {
  const many = Array.from({ length: 6000 }, (_, i) => ({ ...host(`198.51.100.${i % 250}`, `2026-12-21T00:00:00Z`), ether_address: `02:00:00:00:${(i >> 8).toString(16).padStart(2, '0')}:${(i & 255).toString(16).padStart(2, '0')}` }));
  const last = { ...host('192.0.2.9', '2026-01-01T00:00:00Z'), ether_address: '02:00:00:00:ff:01' };
  const fw = featureHarness(devices, { api: { ...noLease, 'GET /hostdiscovery/service/search': { rows: [...many, last] } } });
  expect(await fw.text('find_device_by_mac', { mac: '02:00:00:00:ff:01' })).toMatch(/192\.0\.2\.9 .* no DHCP lease/);
  const failing = featureHarness(devices, { api: noLease, allowed: /lease/ });
  expect(await failing.text('find_device_by_mac', { mac: '02:00:00:00:ff:01' })).toMatch(/No device found .*Host discovery could not be checked/);
});

it('on 25.7 the rows have device names and no times', async () => {
  const old = (dev: string, ip: string) => ({ source: 'discovery', interface_name: dev, ether_address: '02:00:00:00:00:0a', ip_address: ip, organization_name: '' });
  const fw = featureHarness(devices, { api: {
    'GET /hostdiscovery/service/search': { rows: [old('igc0', '192.0.2.5'), old('igc1', '198.51.100.5')] },
    'GET /diagnostics/interface/get_interface_names': { igc0: 'LAN', igc1: 'DMZ' },
    'GET /kea/leases4/search': { rows: [] }, 'GET /kea/leases4/search': { rows: [] }, 'GET /dhcpv4/leases/searchLease': { rows: [] }, 'GET /dhcpv4/leases/searchLease': { rows: [] },
  } });
  const want = { total: 1, hosts: [{ mac: '02:00:00:00:00:0a', ip: '192.0.2.5', interface: 'LAN' }] };
  expect(JSON.parse(await fw.text('list_discovered_hosts', { interface: 'lan' }))).toEqual(want);
  expect(JSON.parse(await fw.text('list_discovered_hosts', { interface: 'igc0' }))).toEqual(want);
  expect(await fw.text('list_discovered_hosts', { interface: 'wan' })).toMatch(/on "wan", and whether that interface exists could not be checked\. Known: .*LAN.*DMZ.*Status: Interfaces/);
  expect(await fw.text('find_device_by_mac', { mac: '02:00:00:00:00:0a' })).not.toMatch(/undefined/);
});

it('says when the answer is only the ARP table', async () => {
  const fw = featureHarness(devices, { api: { 'GET /hostdiscovery/service/search': { rows: [{ ...host('192.0.2.5', ''), first_seen: '', source: 'arp-ndp' }] } } });
  const r = JSON.parse(await fw.text('list_discovered_hosts'));
  expect(r.note).toMatch(/discovery is off/);
  expect(r.hosts[0]).not.toHaveProperty('lastSeen');
});
