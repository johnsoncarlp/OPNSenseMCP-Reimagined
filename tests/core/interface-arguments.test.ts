// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Every read tool that takes an interface knows it by identifier, description
// and device, and refuses one that does not exist: an empty list would read as
// "nothing there" (#274, #275).
import { describe, it, expect } from '@jest/globals';
import { TOOLS } from '../../src/features/index.js';
import { featureHarness, type ApiReplies } from '../helpers/feature-harness.js';

const NAMES = { identifier: 'opt3', description: 'IoT', device: 'vlan0.20' };
const lease = (n: number, opt: string, descr: string, dev: string) => ({ address: `192.0.2.${n}`, hwaddr: `02:00:00:00:00:0${n}`, hostname: `host${n}`, if: dev, if_name: opt, if_descr: descr, state: 0 });
const LOOKUP: ApiReplies = {
  'GET /diagnostics/interface/get_interface_names': { 'vlan0.20': 'IoT', igc3: 'LAN', igc9: 'Empty' },
  'GET /interfaces/overview/interfacesInfo': { rows: [{ identifier: 'opt3', device: 'vlan0.20', description: 'IoT' }, { identifier: 'lan', device: 'igc3', description: 'LAN' }, { identifier: 'opt9', device: 'igc9', description: 'Empty' }] },
};
// The answers as OPNsense gives them: something on IoT (host1), something on LAN (host2).
const CASES: Record<string, { api: ApiReplies; property?: string; args?: object }> = {
  list_kea_leases: { api: { 'GET /kea/leases4/search': { rows: [lease(1, 'opt3', 'IoT', 'vlan0.20'), lease(2, 'lan', 'LAN', 'igc3')] } } },
  list_dhcp_leases: { api: { 'GET /kea/leases4/search': { rows: [lease(1, 'opt3', 'IoT', 'vlan0.20'), lease(2, 'lan', 'LAN', 'igc3')] } } },
  get_firewall_log: { api: { 'GET /diagnostics/firewall/log': [
    { __timestamp__: '2026-12-28T10:00:02', action: 'block', interface: 'vlan0.20', dir: 'in', label: 'host1' }, { __timestamp__: '2026-12-28T10:00:01', action: 'pass', interface: 'igc3', dir: 'in', label: 'host2' }] } },
  list_routes: { api: { 'GET /diagnostics/interface/get_routes': [
    { proto: 'ipv4', destination: 'host1', netif: 'vlan0.20', intf_description: 'IoT' }, { proto: 'ipv4', destination: 'host2', netif: 'igc3', intf_description: 'LAN' }] } },
  list_discovered_hosts: { api: { 'GET /hostdiscovery/service/search': { rows: [
    { ether_address: '02:00:00:00:00:01', ip_address: '192.0.2.1', interface_name: 'IoT', organization_name: 'host1', last_seen: '2026-12-28' },
    { ether_address: '02:00:00:00:00:02', ip_address: '192.0.2.2', interface_name: 'LAN', organization_name: 'host2', last_seen: '2026-12-28' }] } } },
  find_arp_by_interface: { api: { 'GET /diagnostics/interface/search_arp': { rows: [
    { ip: '192.0.2.1', mac: '02:00:00:00:00:01', intf: 'vlan0.20', intf_description: 'IoT', hostname: 'host1' }, { ip: '192.0.2.2', mac: '02:00:00:00:00:02', intf: 'igc3', intf_description: 'LAN', hostname: 'host2' }] } } },
};
// Read tools checked elsewhere, or whose argument is something else.
const ELSEWHERE: Record<string, string> = {
  list_firewall_rule_order: 'tests/features/firewall-rules/rule-order.test.ts',
  get_interface_statistics: 'tests/features/interfaces', get_interface_traffic: 'tests/features/interfaces', get_top_talkers: 'tests/features/diagnostics',
  interface_get_config: 'tests/features/interfaces', get_vlan: 'the parent of a VLAN', ssh_test_vlan_connectivity: 'a device, checked on the firewall',
};
const call = async (tool: string, name: string, more: ApiReplies = {}) => {
  const t = TOOLS.find(x => x.definition.name === tool)!;
  return featureHarness(t.feature, { api: { ...LOOKUP, ...CASES[tool].api, ...more } }).text(tool, { interface: name });
};

it('every read tool with an interface argument is checked', () => {
  const taking = TOOLS.filter(t => t.writes === 'none' && Object.keys((t.definition.inputSchema as any).properties ?? {}).some(p => /interface/i.test(p))).map(t => t.definition.name);
  expect(taking.filter(t => !(t in ELSEWHERE)).sort()).toEqual(Object.keys(CASES).sort());
});

describe.each(Object.keys(CASES))('%s', tool => {
  it.each(Object.entries(NAMES))('finds an interface by its %s', async (_kind, name) => {
    for (const spelled of [name, name.toUpperCase()]) {
      const text = await call(tool, spelled);
      expect(text).toMatch(/host1|192\.0\.2\.1\b/);
      expect(text).not.toMatch(/host2|192\.0\.2\.2\b/);
    }
  });

  it('refuses an interface that does not exist, and names the others', async () => {
    expect(await call(tool, 'opt99')).toMatch(/There is no interface \\?"opt99\\?"\. Known: .*IoT/);
  });

  it('an interface with nothing on it is no error', async () => {
    const text = await call(tool, 'opt9');
    expect(text).not.toMatch(/There is no interface|host1|host2/);
  });
});

it('get_firewall_log says how far back it looked when nothing matches', async () => {
  expect(JSON.parse(await call('get_firewall_log', 'opt9'))).toEqual({ scanned: 2, entries: [], note: 'No match in the last 2 log lines, from 2026-12-28T10:00:01 to 2026-12-28T10:00:02. The log holds nothing older.' });
  const t = TOOLS.find(x => x.definition.name === 'get_firewall_log')!;
  const h = featureHarness(t.feature, { api: { ...LOOKUP, ...CASES.get_firewall_log.api } });
  expect(JSON.parse(await h.text('get_firewall_log', { src: '192.0.2.9', limit: 2 })).note).toMatch(/Older lines were not read: raise limit \(max 5000\)/);
});

it('list_dhcp_leases fails when no DHCP server could be read, instead of "no leases"', async () => {
  const t = TOOLS.find(x => x.definition.name === 'list_dhcp_leases')!;
  expect(await featureHarness(t.feature, { api: {} }).text('list_dhcp_leases')).toMatch(/could not be read \(isc: .*kea: .*dnsmasq: /);
});

describe('leases from two DHCP servers', () => {
  // ISC gives the identifier and the description, Kea the device too.
  const isc = { address: '192.0.2.3', mac: '02:00:00:00:00:03', hostname: 'host3', if: 'opt3', if_descr: 'IoT', state: 'active' };
  const other = { address: '192.0.2.4', mac: '02:00:00:00:00:04', hostname: 'host4', if: 'lan', if_descr: 'LAN', state: 'active' };
  const ISC = { 'GET /dhcpv4/leases/search_lease': { rows: [isc, other] } };

  it.each(Object.values(NAMES))('%s finds both', async name => {
    const text = await call('list_dhcp_leases', name, ISC);
    for (const host of ['host1', 'host3']) expect(text).toContain(host);
    expect(text).not.toMatch(/host2|host4/);
  });

  it.each(Object.values(NAMES))('%s finds those of ISC alone', async name => {
    const text = await call('list_dhcp_leases', name, { ...ISC, 'GET /kea/leases4/search': { rows: [] } });
    expect(text).toContain('host3');
    expect(text).not.toContain('host4');
  });
});

describe('a key that may not list the interfaces', () => {
  const limited = (tool: string, name: string) => {
    const t = TOOLS.find(x => x.definition.name === tool)!;
    return featureHarness(t.feature, { api: CASES[tool].api }).text(tool, { interface: name });
  };

  it.each(Object.keys(CASES))('%s does not claim that an interface without rows does not exist', async tool => {
    const text = await limited(tool, 'Empty');
    expect(text).not.toMatch(/There is no interface/);
    expect(text).toMatch(/whether that interface exists could not be checked.*(IoT|vlan0\.20).*Status: Interfaces/);
  });

  it.each(Object.values(NAMES))('list_dhcp_leases finds %s by what the leases say', async name => {
    const text = await limited('list_dhcp_leases', name);
    expect(text).toContain('host1');
    expect(text).not.toContain('host2');
  });
});

describe('one interface is described with the identifier of another', () => {
  // lan was renamed "Home", and opt1 is described "LAN".
  const api: ApiReplies = {
    'GET /diagnostics/interface/get_interface_names': { igb0: 'Home', igb1: 'LAN' },
    'GET /interfaces/overview/interfacesInfo': { rows: [{ identifier: 'lan', device: 'igb0', description: 'Home' }, { identifier: 'opt1', device: 'igb1', description: 'LAN' }] },
    'GET /kea/leases4/search': { rows: [lease(1, 'lan', 'Home', 'igb0'), lease(2, 'opt1', 'LAN', 'igb1')] },
    'GET /diagnostics/interface/search_arp': { rows: [
      { ip: '192.0.2.1', mac: '02:00:00:00:00:01', intf: 'igb0', intf_description: 'Home' }, { ip: '192.0.2.2', mac: '02:00:00:00:00:02', intf: 'igb1', intf_description: 'LAN' }] },
  };
  it.each(['list_kea_leases', 'list_dhcp_leases', 'find_arp_by_interface'].flatMap(tool => [['Home', 1], ['igb0', 1], ['lan', 1], ['opt1', 2], ['igb1', 2]].map(([name, host]) => [tool, name, host] as [string, string, number])))('%s %s: the rows of one interface', async (tool, name, host) => {
    const t = TOOLS.find(x => x.definition.name === tool)!;
    const text = await featureHarness(t.feature, { api }).text(tool, { interface: name });
    expect(text).toMatch(new RegExp(`192\\.0\\.2\\.${host}\\b`));
    expect(text).not.toMatch(new RegExp(`192\\.0\\.2\\.${3 - host}\\b`));
  });

  it('"lan" without leases there is no reason to show those of opt1', async () => {
    const t = TOOLS.find(x => x.definition.name === 'list_kea_leases')!;
    const text = await featureHarness(t.feature, { api: { ...api, 'GET /kea/leases4/search': { rows: [lease(2, 'opt1', 'LAN', 'igb1')] } } }).text('list_kea_leases', { interface: 'lan' });
    expect(text).not.toContain('192.0.2.2');
  });
});
