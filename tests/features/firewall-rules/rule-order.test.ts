// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { RuleOrderResource, tierOf } from '../../../src/resources/firewall/rule-order.js';

describe('tierOf', () => {
  it.each([
    ['000001.1000001', 'automatic'], ['010000.0000003', 'automatic'], ['200000.0000002', 'floating'],
    ['300000.0000010', 'group'], ['300005.0000010', 'group'], ['600000.0000010', 'not applied'], ['400000.0000100', 'interface'], ['500000.1', 'automatic'], ['550000.1', 'other'], ['', 'other'],
  ])('%s -> %s', (so, tier) => expect(tierOf(so)).toBe(tier));
});

describe('RuleOrderResource', () => {
  const rows = [
    { uuid: 'iface-pass', sort_order: '400000.0000001', sequence: '1', enabled: '1', '%action': 'Pass', '%interface': 'IoT', description: 'iot pass' },
    { uuid: 'group-block', sort_order: '300000.0000050', sequence: '50', enabled: '1', '%action': 'Block', interface: 'trust_iot', description: 'group block' },
    { uuid: 'auto', sort_order: '000001.1', enabled: '1', action: 'block' },
    { uuid: 'other-iface', sort_order: '400000.0000002', sequence: '2', enabled: '1', '%interface': 'LAN', description: 'lan' },
  ];
  const client = {
    get search() { return this.post; },
    post: jest.fn(async () => ({ rows })),
    get: jest.fn(async () => ({ stats: { 'iface-pass': { packets: 0, states: 0 }, 'group-block': { packets: 12, states: 1 } } })),
  };

  it('orders by tier before sequence and drops automatic rules by default', async () => {
    const { rules } = await new RuleOrderResource(client as any).list();
    expect(rules.map(r => r.uuid)).toEqual(['group-block', 'iface-pass', 'other-iface']);
    expect(rules[0]).toMatchObject({ tier: 'group', packets: 12 });
  });

  it('filters to one interface (keeping group/floating) and to unused rules', async () => {
    const r = new RuleOrderResource(client as any);
    expect((await r.list({ interface: 'iot' })).rules.map(x => x.uuid)).toEqual(['group-block', 'iface-pass']);
    expect((await r.list({ unusedOnly: true })).rules.map(x => x.uuid)).toEqual(['iface-pass']);
  });
});

describe('RuleOrderResource on 25.1.5 - 26.1.0', () => {
  it('fetches the single-interface rules that search_rule without an interface leaves out', async () => {
    const floating = { uuid: 'float', sort_order: '200000.0000001', enabled: '1', description: 'floating' };
    const wanRule = { uuid: 'wan-rule', sort_order: '400000.0000001', enabled: '1', description: 'on wan' };
    const post = jest.fn(async (_p: string, body: any) => ({ rows: body.interface === 'wan' ? [wanRule, floating] : [floating] }));
    const get = jest.fn(async (p: string) => p === '/firewall/filter/get'
      ? { filter: { rules: { rule: {
          float: { interface: { wan: { selected: 1 }, lan: { selected: 1 } } },
          'wan-rule': { interface: { wan: { value: 'WAN', selected: 1 }, lan: { value: 'LAN', selected: 0 } } },
        } } } }
      : { stats: {} });
    const { rules } = await new RuleOrderResource({ post, get, search: post } as any).list();
    expect(rules.map(r => r.uuid)).toEqual(['float', 'wan-rule']);
    expect(post.mock.calls.filter(([, b]: any) => b.interface === 'wan')).toHaveLength(1);
  });
});
