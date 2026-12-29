// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import log from '../../../src/features/firewall-log.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const RULE = '11111111-2222-4333-8444-555555555555';
const state = (n: number, src_addr: string, dst_addr: string, label = 'x') => ({ id: `0${n}/aa`, src_addr, dst_addr, label, proto: 'tcp' });
const TABLE = [
  state(1, '192.0.2.1', '198.51.100.7', RULE), state(2, '192.0.2.132', '198.51.100.7'),
  state(3, '2001:db8::1', '2001:db8:1::2'), state(4, '203.0.113.5', '192.0.2.1'),
];

function setup(opts: { dryRun?: boolean; rows?: any[]; total?: number; reply?: string } = {}) {
  const rows = opts.rows ?? TABLE;
  const api: Record<string, unknown> = {
    'POST /diagnostics/firewall/query_states': { rows, total: opts.total ?? rows.length },
    'POST /diagnostics/firewall/kill_states': { result: 'ok', dropped_states: 2 },
  };
  for (const r of rows.slice(0, 10)) api[`POST /diagnostics/firewall/del_state/${r.id}`] = { result: opts.reply ?? 'killed 1 states\n' };
  const h = featureHarness(log, { dryRun: opts.dryRun, api });
  return { ...h, killed: () => h.requests.filter(r => r.path.includes('del_state')).map(r => r.path.split('del_state/')[1]).sort(),
    whole: () => h.requests.filter(r => r.path.endsWith('kill_states')).map(r => r.body) };
}

describe('clear_firewall_states', () => {
  it('refuses to drop every state', async () => {
    const t = setup();
    expect(await t.text('clear_firewall_states', {})).toMatch(/refusing to drop every state/);
    expect(t.requests).toEqual([]);
  });

  it('gives a plain IPv4 address to OPNsense as it is', async () => {
    const t = setup();
    expect(await t.text('clear_firewall_states', { filter: '192.0.2.1' })).toMatch(/Dropped 2/);
    expect(t.whole()).toEqual([{ filter: '192.0.2.1' }]);
  });

  // OPNsense strips '/', ':' and '-': these matched nothing, or 192.0.2.132.
  it.each([
    ['192.0.2.1/32', ['01/aa', '04/aa']], ['192.0.2.0/24', ['01/aa', '02/aa', '04/aa']],
    ['2001:db8::/64', ['03/aa']], ['2001:DB8:0::1', ['03/aa']],
  ])('drops exactly the states of %s', async (filter, ids) => {
    const t = setup();
    expect(await t.text('clear_firewall_states', { filter })).toMatch(new RegExp(`Dropped ${ids.length} `));
    expect(t.killed()).toEqual(ids);
    expect(t.whole()).toEqual([]);
  });

  it('drops the states of a rule, and with a filter only those that match both', async () => {
    const t = setup();
    await t.call('clear_firewall_states', { ruleId: RULE });
    expect(t.killed()).toEqual(['01/aa']);
    const both = setup();
    expect(await both.text('clear_firewall_states', { ruleId: RULE, filter: '203.0.113.5' })).toMatch(/Dropped 0/);
    expect(both.killed()).toEqual([]);
  });

  it('drops nothing when it cannot do it completely', async () => {
    const partial = setup({ total: 60_000 });
    expect(await partial.text('clear_firewall_states', { ruleId: RULE })).toMatch(/Nothing dropped: the state table is too large/);
    const many = setup({ rows: Array.from({ length: 2001 }, (_, i) => ({ ...state(0, '192.0.2.1', '192.0.2.2'), id: `${i.toString(16)}/aa` })) });
    expect(await many.text('clear_firewall_states', { filter: '192.0.2.0/24' })).toMatch(/Nothing dropped: 2001 states match/);
    expect([...partial.killed(), ...many.killed()]).toEqual([]);
  });

  // OPNsense: current 0 when it could not read the table, 1 when there is nothing in it.
  it('does not take a failed query for "no states"', async () => {
    const answer = (current: number) => featureHarness(log, { api: { 'POST /diagnostics/firewall/query_states': { rows: [], rowCount: 0, total: 0, current } } });
    expect(await answer(0).text('clear_firewall_states', { filter: '192.0.2.0/24' })).toMatch(/could not read the state table/);
    expect(await answer(0).text('list_firewall_states', {})).toMatch(/could not read the state table/);
    expect(await answer(1).text('clear_firewall_states', { filter: '192.0.2.0/24' })).toMatch(/Dropped 0/);
  });

  it('reports states that were not dropped, refuses a typo, and sends nothing in a dry run', async () => {
    expect(await setup({ reply: 'pfctl: Operation not permitted' }).text('clear_firewall_states', { filter: '192.0.2.0/24' }))
      .toMatch(/0 state\(s\) dropped, 3 of 3 not: pfctl: Operation not permitted/);
    expect(await setup().text('clear_firewall_states', { filter: '192.0.2.0/33' })).toMatch(/must be an IP address or a CIDR/);
    const dry = setup({ dryRun: true });
    expect(await dry.text('clear_firewall_states', { filter: '192.0.2.0/24' })).toMatch(/DRY RUN/);
    expect(dry.killed()).toEqual([]);
  });
});
