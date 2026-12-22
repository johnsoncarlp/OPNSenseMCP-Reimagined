// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { InterfaceConfigResource } from '../../../src/resources/network/interfaces.js';

const opt = (sel: string, ...others: string[]) =>
  Object.fromEntries([sel, ...others].map(k => [k, { value: k, selected: k === sel ? 1 : 0 }]));

// Shapes as interfaces/assignment returns them (26.7): search rows are flat,
// get_item has option fields as {key: {value, selected}}.
const rows = [
  { identifier: 'wan', descr: 'Uplink', if: 'igb0', enable: '1', blockpriv: '1', blockbogons: '1', type4: 'dhcp', type6: 'dhcp6', gateway: '', gatewayv6: '' },
  { identifier: 'lan', descr: 'LAN', if: 'igb1', enable: '1', blockpriv: '0', blockbogons: '0', type4: 'staticv4', type6: 'staticv6', gateway: '', gatewayv6: '' },
  { identifier: 'opt1', descr: 'DMZ', if: 'vlan0.60', enable: '1', blockpriv: '1', blockbogons: '0', type4: 'staticv4', type6: '', gateway: '', gatewayv6: '' },
  { identifier: 'opt2', descr: 'StaticUplink', if: 'igb2', enable: '1', blockpriv: '1', blockbogons: '1', type4: 'staticv4', type6: '', gateway: 'UPLINK2_GW', gatewayv6: '' },
];
const item = (r: any) => ({ interface: { ...r, if: opt(r.if, 'igb9'), type4: opt(r.type4 || 'none', 'staticv4', 'dhcp'), type6: opt(r.type6 || 'none', 'staticv6') } });

function mockClient(opts: { pending?: boolean; setResult?: any; dryRun?: boolean } = {}) {
  const get = jest.fn(async (path: string) => {
    if (path === '/interfaces/assignment/pending') return { status: opts.pending ? 'pending' : 'ok' };
    const id = path.split('/').pop();
    const r = rows.find(x => x.identifier === id);
    return r ? item(r) : {};
  });
  const post = jest.fn(async (path: string, _data?: any) => {
    if (path.endsWith('/search_item')) return { rows, total: rows.length };
    if (opts.dryRun) return { result: 'dry-run', dryRun: true };
    if (path.includes('/set_item/')) return opts.setResult ?? { result: 'saved' };
    if (path.endsWith('/reconfigure')) return { status: 'ok' };
    return {};
  });
  return { client: { get, post, search: post } as any, get, post };
}

describe('flattenAssignment', () => {
  it('flattens option fields to the selected key', () => {
    const a = InterfaceConfigResource.flattenAssignment(item(rows[2]).interface);
    expect(a).toMatchObject({ identifier: 'opt1', device: 'vlan0.60', type4: 'staticv4', blockpriv: '1' });
  });

});

describe('InterfaceConfigResource writes', () => {
  it('resolves descriptions and sends only changed fields, then one reconfigure', async () => {
    const { client, post } = mockClient();
    const res = await new InterfaceConfigResource(client).updateInterfaceConfig('dmz', { blockpriv: '0', blockbogons: '0' });
    expect(res).toMatchObject({ changed: true, changes: { opt1: { blockpriv: '0' } } });
    const writes = post.mock.calls.filter(c => !c[0].endsWith('/search_item'));
    expect(writes).toEqual([
      ['/interfaces/assignment/set_item/opt1', { interface: { blockpriv: '0' } }],
      ['/interfaces/assignment/reconfigure', {}],
    ]);
  });

  it('sends nothing when already set', async () => {
    const { client, post } = mockClient();
    const res = await new InterfaceConfigResource(client).updateInterfaceConfig('lan', { blockpriv: '0', blockbogons: '0' });
    expect(res.changed).toBe(false);
    expect(post.mock.calls.filter(c => !c[0].endsWith('/search_item'))).toEqual([]);
  });

  it('refuses to stage when other changes are pending', async () => {
    const { client, post } = mockClient({ pending: true });
    await expect(new InterfaceConfigResource(client).updateInterfaceConfig('opt1', { blockpriv: '0' })).rejects.toThrow(/staged but not applied/);
    expect(post.mock.calls.filter(c => !c[0].endsWith('/search_item'))).toEqual([]);
  });

  it('reports validation failures and does not reconfigure', async () => {
    const { client, post } = mockClient({ setResult: { result: 'failed', validations: { 'interface.mtu': 'bad' } } });
    await expect(new InterfaceConfigResource(client).updateInterfaceConfig('opt1', { mtu: '10' })).rejects.toThrow(/rejected.*interface\.mtu/);
    expect(post.mock.calls.some(c => c[0].endsWith('/reconfigure'))).toBe(false);
  });

  it('rejects fields it does not manage and non-boolean flags', async () => {
    const r = new InterfaceConfigResource(mockClient().client);
    await expect(r.updateInterfaceConfig('opt1', { ipaddr: '10.0.0.1' } as any)).rejects.toThrow(/cannot be changed/);
    await expect(r.updateInterfaceConfig('opt1', { blockpriv: 'yes' })).rejects.toThrow(/'0' or '1'/);
  });

  it('reports a dry run as unchanged', async () => {
    const { client } = mockClient({ dryRun: true });
    const res = await new InterfaceConfigResource(client).updateInterfaceConfig('opt1', { blockpriv: '0', enable: '1' });
    expect(res).toMatchObject({ changed: false, dryRun: true, changes: { opt1: { blockpriv: '0' } } });
  });
});
