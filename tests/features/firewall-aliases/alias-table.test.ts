// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// alias_table_add/remove/flush (#40): the live table of an external alias only.
import { describe, it, expect } from '@jest/globals';
import aliases from '../../../src/features/firewall-aliases.js';
import { featureHarness, type HarnessOptions } from '../../helpers/feature-harness.js';

const UUID = '11111111-2222-3333-4444-555555555555';
const item = (type: string) => ({ alias: { name: 'blocked', type: { [type]: { value: type, selected: 1 }, host: { value: 'host', selected: type === 'host' ? 1 : 0 } }, content: {} } });
const fw = (type = 'external', table: string[] = ['192.0.2.7'], opts: HarnessOptions = {}) => featureHarness(aliases, { ...opts, api: {
  'GET /firewall/alias/getAliasUUID/blocked': { uuid: UUID },
  [`GET /firewall/alias/getItem/${UUID}`]: item(type),
  'POST /firewall/alias_util/add/blocked': { status: 'done' },
  'POST /firewall/alias_util/delete/blocked': { status: 'done' },
  'POST /firewall/alias_util/flush/blocked': { status: 'done' },
  'POST /firewall/alias_util/list/blocked': { total: table.length, rows: table.map(ip => ({ ip })) },
  ...opts.api,
} });

describe('alias table tools', () => {
  it('adds an address and checks that it is in the table', async () => {
    const h = fw();
    expect(JSON.parse(await h.text('alias_table_add', { alias: 'blocked', address: '192.0.2.7' }))).toEqual({ alias: 'blocked', action: 'add', address: '192.0.2.7', entries: 1 });
    expect(h.requests).toContainEqual(expect.objectContaining({ method: 'POST', path: '/firewall/alias_util/add/blocked', body: { address: '192.0.2.7' } }));
  });

  it('does not trust "done" when the address did not arrive', async () => {
    expect(await fw('external', []).text('alias_table_add', { alias: 'blocked', address: '192.0.2.7' })).toMatch(/is not in blocked/);
  });

  it('removes and empties', async () => {
    expect(JSON.parse(await fw('external', []).text('alias_table_remove', { alias: 'blocked', address: '192.0.2.7' })).entries).toBe(0);
    expect(await fw('external', ['192.0.2.7']).text('alias_table_remove', { alias: 'blocked', address: '192.0.2.7' })).toMatch(/still in blocked/);
    expect(JSON.parse(await fw('external', []).text('alias_table_flush', { alias: 'blocked' })).entries).toBe(0);
  });

  it('refuses host and network aliases, which OPNsense would change in the configuration', async () => {
    const h = fw('host');
    expect(await h.text('alias_table_add', { alias: 'blocked', address: '192.0.2.7' })).toMatch(/host alias.*update_firewall_alias/);
    expect(h.requests.some(c => c.path.includes('alias_util/add'))).toBe(false);
  });

  it.each(['pc.example.net', '192.0.2.0/33', '2001:db8::/129', '192.0.2.1/24/1', '', 'fe80::1%em0'])('refuses %p as an address', async address => {
    expect(await fw().text('alias_table_add', { alias: 'blocked', address })).toMatch(/Not an address|required/);
  });

  it.each([
    ['2001:DB8:0:0::1', '2001:db8::1', ['2001:db8::1']],
    ['2001:db8:0:0:0:0:0:1/128', '2001:db8::1', ['2001:db8::1']],
    ['192.0.2.5/24', '192.0.2.0/24', ['192.0.2.0/24']],
    ['192.0.2.7/32', '192.0.2.7', ['192.0.2.7']],
    ['::ffff:192.0.2.7', '::ffff:c000:207', ['::ffff:192.0.2.7']],
  ])('sends %p as pf lists it and finds it there (#227)', async (given, sent, table) => {
    const h = fw('external', table);
    const r = JSON.parse(await h.text('alias_table_add', { alias: 'blocked', address: given }));
    expect(r).toMatchObject({ address: sent, entries: 1 });
    if (given !== sent) expect(r.given).toBe(given);
    expect(h.requests.find(c => c.path === '/firewall/alias_util/add/blocked')?.body).toEqual({ address: sent });
  });

  it('finds a removed address still there in another form (#227)', async () => {
    expect(await fw('external', ['2001:db8::1']).text('alias_table_remove', { alias: 'blocked', address: '2001:DB8::0:1' })).toMatch(/still in blocked/);
  });

  it('accepts IPv6 and networks', async () => {
    expect(await fw('external', ['2001:db8::/64']).text('alias_table_add', { alias: 'blocked', address: '2001:db8::/64' })).toContain('"entries": 1');
  });
});

describe('create_firewall_alias', () => {
  it('creates an external alias without entries', async () => {
    const h = featureHarness(aliases, { api: { 'POST /firewall/alias/addItem': { result: 'saved', uuid: UUID }, 'POST /firewall/alias/reconfigure': { status: 'ok' } } });
    expect(await h.text('create_firewall_alias', { name: 'quarantine', type: 'external' })).toContain(`uuid ${UUID}`);
    expect(h.requests.find(r => r.path === '/firewall/alias/addItem')?.body).toMatchObject({ alias: { name: 'quarantine', type: 'external', content: '' } });
  });
});
