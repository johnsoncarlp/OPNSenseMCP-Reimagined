// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import { mock } from '../../helpers/mock-client.js';
import { GatewayResource } from '../../../src/resources/routing/gateways.js';

const GW = '6c6bb70e-0180-4426-9b9a-3d00ce4b6839';
const GROUP = '7952d655-8b2f-46ef-8720-7a4abbdc84e3';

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

it('refuses a gateway group uuid that does not exist: OPNsense would create a group (#266)', async () => {
  const c = mock({ '/routing/group_settings/search': { rows: [{ uuid: GROUP, name: 'WAN_LB', item: 'A' }] }, '/routing/group_settings/set/': { result: 'saved' } });
  await expect(new GatewayResource(c as any).updateGroup(GW, { trigger: 'down' } as any)).rejects.toThrow(/No gateway group/);
  expect(c.calls.some(x => x[1].includes('/set/'))).toBe(false);
});
