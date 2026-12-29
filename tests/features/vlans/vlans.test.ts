// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// The stand-in answers as VlanSettingsController does: `if` is a list of
// options in the form, and a label in the rows; setItem reads `if`, `tag` and
// `vlanif` from the request.
import { describe, it, expect } from '@jest/globals';
import vlans from '../../../src/features/vlans.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const A = '00000000-0000-4000-8000-00000000000a', B = '00000000-0000-4000-8000-00000000000b';

function setup(applied: unknown = { status: 'ok' }) {
  const items: Record<string, any> = {
    [A]: { if: 'igc1', tag: '20', vlanif: 'vlan0.20', descr: 'IoT', pcp: '3' },
    [B]: { if: 'igc2', tag: '20', vlanif: 'vlan1.20', descr: 'Guest', pcp: '0' },
    c: { if: 'igc2', tag: '30', vlanif: 'vlan1.30', descr: 'Lab', pcp: '0' },
  };
  const options = (v: string) => Object.fromEntries(['igc1', 'igc2'].map(d => [d, { value: `${d} (00:00:5e:00:53:01) [LAN]`, selected: d === v ? 1 : 0 }]));
  const set = (id: string) => (b: any) => {
    if (typeof b.vlan.if !== 'string' || !b.vlan.tag || !b.vlan.vlanif) return { result: 'failed', validations: { 'vlan.if': 'invalid' } };
    Object.assign(items[id], b.vlan);
    return { result: 'saved' };
  };
  const del = (id: string) => () => { delete items[id]; return { result: 'deleted' }; };
  const h = featureHarness(vlans, { api: {
    'GET /interfaces/vlan_settings/searchItem': () => ({ rows: Object.entries(items).map(([uuid, v]) => ({ uuid, ...v, if: `${v.if} (00:00:5e:00:53:01) [LAN]` })) }),
    'GET /interfaces/vlan_settings/get': () => ({ vlan: { vlan: Object.fromEntries(Object.entries(items).map(([id, v]) => [id, { ...v, if: options(v.if) }])) } }),
    'POST /interfaces/vlan_settings/addItem': (b: any) => { items.new = b.vlan; return { result: 'saved', uuid: 'new' }; },
    [`POST /interfaces/vlan_settings/setItem/${A}`]: set(A), [`POST /interfaces/vlan_settings/setItem/${B}`]: set(B),
    [`POST /interfaces/vlan_settings/delItem/${A}`]: del(A), [`POST /interfaces/vlan_settings/delItem/${B}`]: del(B),
    'POST /interfaces/vlan_settings/reconfigure': applied,
  } });
  return { ...h, items };
}

describe('VLAN tools', () => {
  it('update_vlan changes the description and keeps the rest', async () => {
    const t = setup();
    expect(await t.text('update_vlan', { tag: '20', interface: 'igc2', description: 'Visitors' })).toMatch(/Successfully updated/);
    expect(t.items[B]).toEqual({ if: 'igc2', tag: '20', vlanif: 'vlan1.20', descr: 'Visitors', pcp: '0' });
    expect(t.items[A].descr).toBe('IoT');
  });

  it('refuses a tag that several interfaces have, unless one is named', async () => {
    const t = setup();
    for (const [tool, args] of [['get_vlan', {}], ['delete_vlan', {}], ['update_vlan', { description: 'x' }]] as const) {
      expect(await t.text(tool, { tag: '20', ...args })).toMatch(/exists on several interfaces: igc1, igc2/);
    }
    expect(t.requests.some(r => r.method === 'POST')).toBe(false);
    await t.call('delete_vlan', { tag: '20', interface: 'igc1' });
    expect(Object.keys(t.items)).toEqual([B, 'c']);
  });

  it('creates a tag that another interface has, but not one this interface has', async () => {
    const t = setup();
    expect(await t.text('create_vlan', { interface: 'igc1', tag: '30' })).toMatch(/Successfully created/);
    expect(await t.text('create_vlan', { interface: 'igc2', tag: '30' })).toMatch(/already exists on igc2/);
  });

  it('says when the change is saved but not applied', async () => {
    expect(await setup({ status: 'execute error' }).text('delete_vlan', { tag: '20', interface: 'igc1' })).toMatch(/saved, but OPNsense did not apply it: execute error/);
  });
});
