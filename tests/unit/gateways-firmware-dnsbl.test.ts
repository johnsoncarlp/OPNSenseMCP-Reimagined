// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { GatewayResource } from '../../src/resources/routing/gateways.js';
import { FirmwareResource } from '../../src/resources/system/firmware.js';
import { DnsblAllowlistResource, domainPattern } from '../../src/resources/services/dns/dnsbl-allowlist.js';
import { FirewallAliasResource } from '../../src/resources/firewall/alias.js';
import { StatusResource } from '../../src/resources/diagnostics/status.js';

const GW = '6c6bb70e-0180-4426-9b9a-3d00ce4b6839';
const GROUP = '7952d655-8b2f-46ef-8720-7a4abbdc84e3';

/** Mock client: answers by path prefix, records every call. */
function mock(routes: Record<string, unknown>, opts: { dryRun?: boolean } = {}) {
  const calls: [string, string, any][] = [];
  const answer = (method: string, p: string, body?: any) => {
    calls.push([method, p, body]);
    const key = Object.keys(routes).sort((a, b) => b.length - a.length).find(k => p.startsWith(k));
    const isRead = method === 'GET' || /search|list|find_references|interfaces_info/.test(p);
    if (opts.dryRun && !isRead) return { result: 'dry-run', dryRun: true };
    const v = key ? routes[key] : undefined;
    return typeof v === 'function' ? (v as any)(body) : v;
  };
  return {
    calls,
    get: jest.fn(async (p: string) => answer('GET', p)),
    post: jest.fn(async (p: string, b: any) => answer('POST', p, b)),
  };
}

describe('GatewayResource', () => {
  const rows = { rows: [
    { uuid: GW, name: 'BACKUPWAN_DHCP', interface_descr: 'BackupWAN', ipprotocol: 'inet', gateway: '192.0.2.1', monitor: '', priority: '255', weight: '1', defaultgw: 'False', disabled: '0', status: 'Online', dynamic: 'True' },
    { uuid: 'AUTO_GW', name: 'AUTO_GW', interface_descr: 'X', virtual: true },
  ] };

  it('lists gateways in plain fields', async () => {
    const [g] = await new GatewayResource(mock({ '/routing/settings/search_gateway': rows }) as any).list();
    expect(g).toMatchObject({ name: 'BACKUPWAN_DHCP', interface: 'BackupWAN', protocol: 'IPv4', priority: 255, isDefault: false, dynamic: true });
  });

  it('updates only the given fields, by name, then applies', async () => {
    const c = mock({ '/routing/settings/search_gateway': rows, '/routing/settings/set_gateway/': { result: 'saved' }, '/routing/settings/reconfigure': { status: 'ok' } });
    await new GatewayResource(c as any).update('backupwan_dhcp', { priority: 10, monitor: '198.51.100.1' });
    expect(c.calls.find(x => x[1].startsWith('/routing/settings/set_gateway/'))).toEqual(
      ['POST', `/routing/settings/set_gateway/${GW}`, { gateway_item: { priority: '10', monitor: '198.51.100.1' } }]);
    expect(c.calls.at(-1)?.[1]).toBe('/routing/settings/reconfigure');
  });

  it('does not apply in dry-run, and refuses unknown, unsaved or empty changes', async () => {
    const dry = mock({ '/routing/settings/search_gateway': rows }, { dryRun: true });
    expect(await new GatewayResource(dry as any).update('BACKUPWAN_DHCP', { disabled: true })).toMatchObject({ dryRun: true });
    expect(dry.calls.some(x => x[1].includes('reconfigure'))).toBe(false);
    const r = new GatewayResource(mock({ '/routing/settings/search_gateway': rows }) as any);
    await expect(r.update('nope', { priority: 1 })).rejects.toThrow(/No gateway "nope".*BACKUPWAN_DHCP/);
    await expect(r.update('BACKUPWAN_DHCP', {})).rejects.toThrow(/Nothing to change/);
  });

  it('stores a never-edited (virtual) gateway the way the GUI does: full item to set_gateway/<name>', async () => {
    const c = mock({
      '/routing/settings/search_gateway': rows,
      '/routing/settings/get_gateway/AUTO_GW': { gateway_item: {
        name: 'AUTO_GW', interface: { wan: { value: 'WAN', selected: 1 }, lan: { value: 'LAN', selected: 0 } },
        ipprotocol: { inet: { value: 'IPv4', selected: 1 } }, priority: '254', gateway: 'dynamic' } },
      '/routing/settings/set_gateway/': { result: 'saved' }, '/routing/settings/reconfigure': { status: 'ok' },
    });
    await new GatewayResource(c as any).update('auto_gw', { priority: 250 });
    expect(c.calls.find(x => x[1].startsWith('/routing/settings/set_gateway/'))).toEqual(
      ['POST', '/routing/settings/set_gateway/AUTO_GW',
        { gateway_item: { name: 'AUTO_GW', interface: 'wan', ipprotocol: 'inet', priority: '250', gateway: 'dynamic' } }]);
  });

  it('maps gateway group tiers to item..item5 and back', async () => {
    const c = mock({
      '/routing/group_settings/search': { rows: [{ uuid: GROUP, name: 'WAN_LB', item: 'A,B', item2: 'C', item3: '', trigger: 'down', '%trigger': 'Member Down' }] },
      '/routing/group_settings/set/': { result: 'saved' }, '/routing/group_settings/add': { result: 'saved', uuid: 'new' },
      '/routing/group_settings/reconfigure': { status: 'ok' },
    });
    const r = new GatewayResource(c as any);
    expect((await r.listGroups())[0].tiers).toEqual([['A', 'B'], ['C']]);
    await r.updateGroup('wan_lb', { tiers: [['B'], ['A']] });
    expect(c.calls.find(x => x[1].startsWith('/routing/group_settings/set/'))?.[2]).toEqual(
      { gateway_group: { item: 'B', item2: 'A', item3: '', item4: '', item5: '' } });
    await expect(r.createGroup({ name: 'X', tiers: [[]] })).rejects.toThrow(/Tier 1/);
    await expect(r.createGroup({ name: 'X', tiers: [['A'], ['B'], ['C'], ['D'], ['E'], ['F']] })).rejects.toThrow(/At most 5/);
  });

  it('filters routes and reports a route that is not there', async () => {
    const c = mock({
      '/diagnostics/interface/get_routes': [
        { proto: 'ipv4', destination: 'default', gateway: '192.0.2.1', netif: 'igc0', intf_description: 'PrimaryWAN' },
        { proto: 'ipv6', destination: 'default', gateway: 'fe80::1', netif: 'igc0', intf_description: 'PrimaryWAN' },
        { proto: 'ipv4', destination: '198.51.100.0/24', gateway: 'link#3', netif: 'igc1', intf_description: 'BackupWAN' },
      ],
      '/diagnostics/interface/del_route': { message: 'not_found' },
    });
    const r = new GatewayResource(c as any);
    expect((await r.routes({ family: 'ipv4', interface: 'primarywan' })).map(x => x.gateway)).toEqual(['192.0.2.1']);
    await expect(r.deleteRoute('203.0.113.0/24', '192.0.2.1')).rejects.toThrow(/No route to 203.0.113.0\/24/);
  });
});

describe('FirmwareResource', () => {
  it('starts an update and returns the tail of the progress log', async () => {
    const c = mock({ '/core/firmware/update': { status: 'ok' }, '/core/firmware/upgradestatus': { status: 'running', log: 'a\nb\nc\nd\n' } });
    const f = new FirmwareResource(c as any);
    expect(await f.update()).toEqual({ started: true });
    expect(await f.progress(2)).toEqual({ status: 'running', log: 'c\nd' });
    expect(c.calls.some(x => x[1].includes('upgrade') && x[0] === 'POST')).toBe(false); // never the major upgrade
  });

  it('guards snapshots: ZFS only, safe names, never the active one', async () => {
    const snaps = { rows: [{ uuid: 'aaaaaaaa-0000-4000-8000-000000000001', name: 'default', active: 'NR' }, { uuid: 'aaaaaaaa-0000-4000-8000-000000000002', name: 'old', active: '-' }] };
    const ufs = new FirmwareResource(mock({ '/core/snapshots/is_supported': { supported: false } }) as any);
    await expect(ufs.createSnapshot()).rejects.toThrow(/ZFS/);
    const zfs = mock({ '/core/snapshots/is_supported': { supported: true }, '/core/snapshots/search': snaps, '/core/snapshots/del/': { status: 'ok' } });
    const f = new FirmwareResource(zfs as any);
    await expect(f.createSnapshot('bad name;rm')).rejects.toThrow(/letters, digits/);
    await expect(f.deleteSnapshot('default')).rejects.toThrow(/active boot environment/);
    expect(await f.deleteSnapshot('old')).toEqual({ dryRun: false, name: 'old' });
  });

  it('lists no snapshots when the firewall answers with null rows (26.7.11 without ZFS)', async () => {
    const f = new FirmwareResource(mock({ '/core/snapshots/search': { total: 2, rows: [null, null] } }) as any);
    expect(await f.listSnapshots()).toEqual([]);
  });
});

describe('DNSBL allowlist', () => {
  it('turns a domain into a domain-and-subdomains pattern', () => {
    expect(domainPattern('Example.COM.')).toBe('(.*\\.)?example\\.com$');
    expect(domainPattern('*.example.com')).toBe('(.*\\.)?example\\.com$');
    expect(() => domainPattern('not a domain')).toThrow();
  });

  const policies = { rows: [{ uuid: '5ba827f7-929b-40c1-9715-9114f9093949', description: 'default', enabled: '1', allowlists: '(.*\\.)?a\\.com$' }] };

  it('adds and removes entries, saves, and reloads the blocklists', async () => {
    const c = mock({ '/unbound/settings/search_dnsbl': policies, '/unbound/settings/set_dnsbl/': { result: 'saved' }, '/unbound/service/dnsbl': { status: 'OK' } });
    const res = await new DnsblAllowlistResource(c as any).update({ addDomains: ['b.com'], removeDomains: ['a.com'] });
    expect(res.allowlist).toEqual(['(.*\\.)?b\\.com$']);
    expect(c.calls.find(x => x[1].startsWith('/unbound/settings/set_dnsbl/'))?.[2]).toEqual({ blocklist: { allowlists: '(.*\\.)?b\\.com$' } });
    expect(c.calls.at(-1)?.[1]).toBe('/unbound/service/dnsbl');
  });

  it('sends nothing when the entry is already there, and needs a policy name when there are several', async () => {
    const c = mock({ '/unbound/settings/search_dnsbl': policies });
    expect(await new DnsblAllowlistResource(c as any).update({ addDomains: ['a.com'] })).toMatchObject({ changed: false });
    expect(c.calls.filter(x => x[0] === 'POST' && !x[1].includes('search'))).toEqual([]);
    const two = mock({ '/unbound/settings/search_dnsbl': { rows: [...policies.rows, { ...policies.rows[0], uuid: '5ba827f7-929b-40c1-9715-9114f9093950', description: 'kids' }] } });
    await expect(new DnsblAllowlistResource(two as any).update({ addDomains: ['x.com'] })).rejects.toThrow(/Several DNSBL policies/);
  });
});

describe('alias contents and interface reload', () => {
  it('returns live alias entries and refuses odd alias names', async () => {
    const c = mock({ '/firewall/alias_util/list/': { total: 2, rows: [{ ip: '192.0.2.5' }, { ip: '192.0.2.6' }] },
      '/firewall/alias_util/find_references': { status: 'ok', matches: ['__opt3_network', 'cams'] } });
    const a = new FirewallAliasResource(c as any);
    expect(await a.liveContents('cams', 1)).toEqual({ alias: 'cams', total: 2, entries: ['192.0.2.5'], truncated: true });
    await expect(a.liveContents('../x')).rejects.toThrow(/Not an alias name/);
    expect(await a.aliasesContaining('192.0.2.5')).toEqual(['opt3 network', 'cams']);
  });

  it('reloads an interface by name and reports failure', async () => {
    const rows = { rows: [{ identifier: 'opt1', description: 'BackupWAN', device: 'igc1' }] };
    const ok = mock({ '/interfaces/overview/interfaces_info': rows, '/interfaces/overview/reload_interface/': { message: 'OK' } });
    expect(await new StatusResource(ok as any).reloadInterface('backupwan')).toMatchObject({ interface: 'opt1 (BackupWAN)', dryRun: false });
    expect(ok.calls.at(-1)?.[1]).toBe('/interfaces/overview/reload_interface/opt1');
    const bad = mock({ '/interfaces/overview/interfaces_info': rows, '/interfaces/overview/reload_interface/': { message: 'failed' } });
    await expect(new StatusResource(bad as any).reloadInterface('opt1')).rejects.toThrow(/failed/);
    await expect(new StatusResource(bad as any).reloadInterface('nope')).rejects.toThrow(/Unknown interface "nope".*opt1 \(BackupWAN\)/);
  });
});
