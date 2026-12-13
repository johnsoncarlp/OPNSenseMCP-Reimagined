// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// A limited API key must work with the privilege OPNsense has for the job
// (#170). OPNsense runs get_arp and getArp alike, but checks privileges
// against the URL as sent, and its patterns list one spelling per release.
import { describe, it, expect } from '@jest/globals';
import devices from '../../src/features/devices.js';
import firewallLog from '../../src/features/firewall-log.js';
import routing from '../../src/features/routing.js';
import { featureHarness } from '../helpers/feature-harness.js';

// The patterns of each privilege, from OPNsense's ACL.xml.
const ARP = {
  '25.1': /^\/diagnostics\/interface\/(getArp|search_arp)/,
  '25.7 and later': /^\/diagnostics\/interface\/(get_arp|search_arp)/,
};
const ROUTES = {
  '25.1': /^\/diagnostics\/interface\/getRoutes/,
  '25.7 and later': /^\/diagnostics\/interface\/get_routes/,
};
const LIVE_LOG = {
  '25.1': /^\/diagnostics\/(firewall\/log|interface\/getInterfaceNames$)/,
  '25.7 and later': /^\/diagnostics\/(firewall\/log|interface\/get_interface_names$)/,
};

const arp = [{ ip: '192.0.2.10', mac: '02:00:00:00:00:01', intf: 'igc1', hostname: 'printer' }];
const route = [{ proto: 'ipv4', destination: 'default', gateway: '192.0.2.1', netif: 'igc0' }];
const names = { igc0: 'WAN' };
const api = {
  'POST /diagnostics/interface/search_arp': { total: 1, rows: arp },
  'GET /diagnostics/interface/get_arp': arp,
  'GET /diagnostics/interface/getArp': arp,
  'GET /diagnostics/interface/get_routes': route,
  'GET /diagnostics/interface/getRoutes': route,
  'GET /diagnostics/interface/get_interface_names': names,
  'GET /diagnostics/interface/getInterfaceNames': names,
};

describe.each(Object.entries(ARP))('"Diagnostics: ARP Table" on %s', (_release, allowed) => {
  it.each([
    ['list_arp_entries', {}],
    ['find_arp_by_ip', { ipPattern: '192.0.2.10' }],
    ['find_arp_by_hostname', { pattern: 'printer' }],
    ['get_arp_stats', {}],
  ])('is enough for %s', async (tool, args) => {
    const h = featureHarness(devices, { api, allowed });
    const answer = await h.text(tool, args);
    expect(answer).not.toMatch(/Forbidden|[Ff]ailed/);
    expect(answer).toMatch(tool === 'get_arp_stats' ? /1/ : /192\.0\.2\.10/);
  });
});

it('still says so when the key has no ARP privilege', async () => {
  const h = featureHarness(devices, { api, allowed: /^\/nothing/ });
  expect(await h.text('list_arp_entries')).toMatch(/Forbidden/);
});

describe.each(Object.entries(ROUTES))('"Diagnostics: Routing tables" on %s', (_release, allowed) => {
  it('is enough for list_routes', async () => {
    expect(await featureHarness(routing, { api, allowed }).text('list_routes')).toMatch(/192\.0\.2\.1/);
  });

  it('is not enough for delete_route, which says what is', async () => {
    const answer = await featureHarness(routing, { api, allowed }).text('delete_route', { destination: '192.0.2.0/24', gateway: '192.0.2.1' });
    expect(answer).toMatch(/needs a user with "All pages"/);
  });
});

describe.each(Object.entries(LIVE_LOG))('"Firewall: Live View" on %s', (_release, allowed) => {
  it('gives get_firewall_log its interface names', async () => {
    const log = [{ __timestamp__: '2026-12-13T00:00:00', action: 'pass', interface: 'igc0', dir: 'in', src: '192.0.2.10', dst: '198.51.100.1' }];
    const h = featureHarness(firewallLog, { api: { ...api, 'GET /diagnostics/firewall/log?limit=500': log }, allowed });
    expect(await h.text('get_firewall_log')).toMatch(/WAN/);
  });
});

it('asks once when the first spelling works, and does not hide other errors', async () => {
  const ok = featureHarness(routing, { api });
  await ok.text('list_routes');
  expect(ok.requests.map(r => r.path)).toEqual(['/diagnostics/interface/get_routes']);
  const missing = featureHarness(routing, { api: {} });
  expect(await missing.text('list_routes')).toMatch(/failed/);
  expect(missing.requests).toHaveLength(1);
});
