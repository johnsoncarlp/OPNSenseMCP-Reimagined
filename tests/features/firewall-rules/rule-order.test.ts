// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { RuleOrderResource, tierOf } from '../../../src/resources/firewall/rule-order.js';
import rulesFeature from '../../../src/features/firewall-rules.js';
import { featureHarness } from '../../helpers/feature-harness.js';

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

  it('filters to unused rules', async () => {
    const { rules, note } = await new RuleOrderResource(client as any).list({ unusedOnly: true });
    expect(rules.map(x => x.uuid)).toEqual(['iface-pass']);
    expect(note).not.toMatch(/NO COUNTERS/);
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

// Like OPNsense: `interface` takes identifiers, adds the groups it is in, and skips rules that exclude it (interfacenot).
describe('interface filter and counters', () => {
  const rule = (uuid: string, tier: string, iface: string, more = {}) => ({ uuid, sort_order: `${tier}.0000001`, enabled: '1', interface: iface, '%interface': NAMES[iface] ?? iface, description: uuid, ...more });
  const NAMES: Record<string, string> = { opt6: 'IoTLAN', opt7: 'Guests', trust: 'trust', untrust: 'untrust' };
  const ROWS = [
    { uuid: 'auto', legacy: true, sort_order: '000001.1', enabled: '1', interface: '', description: 'auto' },
    rule('floating', '200000', ''), rule('not here', '200000', 'opt6', { interfacenot: '1' }),
    rule('trust group', '300000', 'trust'), rule('untrust group', '300001', 'untrust'),
    rule('own', '400000', 'opt6'), rule('own unused', '400000', 'opt6'), rule('other', '400000', 'opt7'),
  ];
  const PACKETS: Record<string, number> = { auto: 9, floating: 5, 'not here': 1, 'trust group': 0, 'untrust group': 0, own: 7, 'own unused': 0, other: 0 };
  const GROUPS: Record<string, string[]> = { opt6: ['trust'], opt7: ['untrust'] };
  const fw = (opts: { stats?: unknown; searchStats?: boolean } = {}) => featureHarness(rulesFeature, { api: {
    'GET /firewall/filter/get': { filter: { rules: { rule: {} } } },
    'GET /firewall/filter/getRule': { rule: { interface: { '': { value: 'any', selected: 1 }, ...Object.fromEntries(Object.entries(NAMES).map(([id, value]) => [id, { value, selected: 0 }])) } } },
    'GET /firewall/filter/search_rule': (q: any) => ({ rows: ROWS
      .filter(r => { if (!q.interface || !r.interface) return true; const hit = [q.interface, ...(GROUPS[q.interface] ?? [])].includes(r.interface); return (r as any).interfacenot ? !hit : hit; })
      .map(r => (q.show_all && opts.searchStats !== false ? { ...r, packets: PACKETS[r.uuid], states: 0 } : r)) }),
    ...(opts.stats === undefined ? {} : { 'GET /firewall/filter_util/rule_stats': opts.stats }),
  } });
  const list = async (h: ReturnType<typeof fw>, args = {}) => JSON.parse(await h.text('list_firewall_rule_order', args));
  const names = (r: any) => r.rules.map((x: any) => x.uuid);

  it.each(['opt6', 'IoTLAN', 'iotlan'])('shows the rules that apply to %s: its own, floating ones and those of its groups', async iface => {
    expect(names(await list(fw(), { interface: iface }))).toEqual(['floating', 'trust group', 'own', 'own unused']);
  });

  it('refuses an interface that does not exist, and names the ones that do', async () => {
    expect(await fw().text('list_firewall_rule_order', { interface: 'opt9' })).toMatch(/There is no interface "opt9".*opt6.*IoTLAN/);
  });

  it('takes the counters from the search when the key may not read rule_stats (26.7)', async () => {
    const r = await list(fw());
    expect(Object.fromEntries(r.rules.map((x: any) => [x.uuid, x.packets]))).toEqual(Object.fromEntries(Object.entries(PACKETS).filter(([k]) => k !== 'auto')));
    expect(r.note).not.toMatch(/NO COUNTERS/);
    expect(names(await list(fw(), { interface: 'opt6', unusedOnly: true }))).toEqual(['trust group', 'own unused']);
  });

  it.each([['refused', undefined], ['failed', { status: 'failed' }]])('says so when the counters cannot be read (%s)', async (_what, stats) => {
    const r = await list(fw({ stats, searchStats: false }));
    expect(r.note).toMatch(/NO COUNTERS: packets and states are null/);
    expect(r.rules.every((x: any) => x.packets === null)).toBe(true);
    // An empty list would mean "every rule is used".
    expect(await fw({ stats, searchStats: false }).text('list_firewall_rule_order', { unusedOnly: true })).toMatch(/Cannot tell which rules are unused/);
  });

  // Up to 25.7 the search lists a rule "not on wan" for wan, and only there.
  it.each([['wan', ['not lan', 'own wan']], ['lan', ['not wan', 'own lan']], ['opt7', ['not wan', 'not lan']]])('25.x: rules with an inverted interface, for %s', async (iface, want) => {
    const legacy = { legacy: true };
    const RULES = [
      rule('not wan', '200000', 'wan', { ...legacy, interfacenot: '1' }), rule('not lan', '200001', 'opt6,lan', { ...legacy, interfacenot: '1' }),
      rule('own wan', '400000', 'wan', legacy), rule('own lan', '400001', 'lan', legacy),
    ];
    const h = featureHarness(rulesFeature, { api: {
      'GET /firewall/filter/get': { filter: { rules: { rule: {} } } },
      'GET /firewall/filter/getRule': { rule: { interface: Object.fromEntries(['wan', 'lan', 'opt6', 'opt7'].map(id => [id, { value: id.toUpperCase(), selected: 0 }])) } },
      'GET /firewall/filter/search_rule': (q: any) => ({ rows: q.show_all && q.interface ? RULES.filter(r => r.interface.split(',').includes(q.interface)) : [] }),
      'GET /firewall/filter_util/rule_stats': { stats: {} },
    } });
    expect(names(await list(h, { interface: iface }))).toEqual(want);
  });

  // OPNsense puts every WireGuard device in the group wireguard, but its search does not know the members.
  describe('the groups OPNsense makes itself', () => {
    const LABELS: Record<string, string> = { opt7: 'Tunnel', lan: 'LAN', wireguard: 'WireGuard (Group)', openvpn: 'OpenVPN (Group)' };
    const RULES = [
      { uuid: 'auto', legacy: true, sort_order: '000001.1', enabled: '1', interface: '', description: 'auto' },
      rule('not wireguard', '200000', 'wireguard', { interfacenot: '1' }), rule('not tunnel', '200001', 'opt7', { interfacenot: '1' }),
      rule('wg block', '300010', 'wireguard', { action: 'block' }), rule('ovpn block', '300010', 'openvpn'),
      rule('tunnel pass', '400000', 'opt7'), rule('lan pass', '400000', 'lan'),
    ];
    const vpn = (names?: object) => featureHarness(rulesFeature, { api: {
      'GET /firewall/filter/get': { filter: { rules: { rule: {} } } },
      'GET /firewall/filter/getRule': { rule: { interface: Object.fromEntries(Object.entries(LABELS).map(([id, value]) => [id, { value, selected: 0 }])) } },
      'GET /firewall/filter/search_rule': (q: any) => ({ rows: RULES.filter(r => !q.interface || !r.interface || ((r as any).interfacenot ? r.interface !== q.interface : r.interface === q.interface)) }),
      'GET /firewall/filter_util/rule_stats': { stats: {} },
      ...(names ? { 'GET /diagnostics/interface/get_interface_names': names } : {}),
    } });

    it('shows the rules of the group of a WireGuard interface, which win from its own', async () => {
      const r = await list(vpn({ wg1: 'Tunnel', igc0: 'LAN' }), { interface: 'opt7' });
      expect(names(r)).toEqual(['wg block', 'tunnel pass']);
      expect(r.note).not.toMatch(/could not be checked/);
    });

    it('leaves them out for another interface', async () => {
      expect(names(await list(vpn({ wg1: 'Tunnel', igc0: 'LAN' }), { interface: 'LAN' }))).toEqual(['not wireguard', 'not tunnel', 'lan pass']);
    });

    it('shows them, and says so, when the device cannot be looked up', async () => {
      const r = await list(vpn(), { interface: 'opt7' });
      expect(names(r)).toEqual(['not wireguard', 'wg block', 'ovpn block', 'tunnel pass']);
      expect(r.note).toMatch(/rules on wireguard and openvpn are listed too, but apply only if .* could not be checked/);
    });
  });

  it('names enabled rules without counters', async () => {
    const stats = { status: 'ok', stats: { own: { packets: 0, states: 0 } } };
    const r = await list(fw({ stats }), { interface: 'opt6', unusedOnly: true });
    expect(names(r)).toEqual(['own']);
    expect(r.note).toMatch(/3 enabled rule\(s\) left out: they have no counters/);
  });
});
