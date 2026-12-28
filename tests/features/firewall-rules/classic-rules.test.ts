// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Rules of the classic rules page are not in filter/get. From 26.1 on every
// search_rule has them; before, only show_all, and only per interface.
import { describe, it, expect } from '@jest/globals';
import rules from '../../../src/features/firewall-rules.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const UUID = '0b6c1a52-1f0e-4c38-9a1d-6f1e2d3c4b5a';
const api = { uuid: UUID, enabled: '1', sort_order: '400000.0000001', action: 'pass', interface: 'lan', description: 'api rule', sequence: '1' };
const auto = { uuid: 'aaaa', legacy: true, sort_order: '000001.1000001', action: 'block', interface: '', description: 'Default deny' };
const classic = { uuid: 'bbbb', legacy: true, sort_order: '400000.1000002', action: 'pass', direction: 'in', interface: 'wan', source_net: 'any', destination_net: '192.0.2.9', destination_port: '22', description: 'old SSH rule' };
const choices = { wan: { value: 'WAN', selected: 0 }, lan: { value: 'LAN', selected: 0 } };

function setup(release: '25.7' | '26.7', search?: () => unknown) {
  const created: any[] = [];
  const h = featureHarness(rules, { api: {
    'GET /firewall/filter/get': { filter: { rules: { rule: { [UUID]: { ...api, action: { pass: { value: 'Pass', selected: 1 } }, interface: { lan: { value: 'LAN', selected: 1 } } } } } } },
    'GET /firewall/filter/getRule': { rule: { interface: choices, categories: [] } },
    'GET /firewall/filter/search_rule': search ?? ((q: any) => ({ rows: release === '26.7' ? [api, auto, classic]
      : q.show_all ? (q.interface === 'wan' ? [auto, classic] : [auto]) : q.interface === 'lan' ? [api] : [] })),
    'GET /firewall/filter_util/rule_stats': { stats: {} },
    'POST /firewall/filter/addRule': (b: any) => { created.push(b.rule); return { result: 'saved', uuid: UUID }; },
    'POST /firewall/filter/apply': { status: 'ok' },
  } });
  const texts = async (tool: string, args = {}) => (await h.call(tool, args)).content.map((c: any) => c.text);
  return { ...h, created, texts };
}

describe.each(['25.7', '26.7'] as const)('classic firewall rules on %s', release => {
  it('list_firewall_rules names the ones it leaves out', async () => {
    const [list, note, ...rest] = await setup(release).texts('list_firewall_rules');
    expect(JSON.parse(list).map((r: any) => r.description)).toEqual(['api rule']);
    expect(note).toMatch(/NOT in the list above: 1 enabled rule/);
    expect(note).toContain('- pass in on wan: any -> 192.0.2.9 port 22 "old SSH rule"');
    expect(rest).toEqual([]);
  });

  it('find_firewall_rules finds them too', async () => {
    const [list, note] = await setup(release).texts('find_firewall_rules', { description: 'ssh' });
    expect(JSON.parse(list)).toEqual([]);
    expect(note).toContain('old SSH rule');
    expect(await setup(release).texts('find_firewall_rules', { description: 'api' })).toHaveLength(1);
  });

  it('list_firewall_rule_order has both kinds, in order', async () => {
    const { rules: order } = JSON.parse(await setup(release).text('list_firewall_rule_order'));
    expect(order.map((r: any) => r.description)).toEqual(['api rule', 'old SSH rule']);
  });
});

it('says that the list is not complete when the others cannot be read', async () => {
  const [, note] = await setup('26.7', () => ({ result: 'failed' })).texts('list_firewall_rules');
  expect(note).toMatch(/NOT COMPLETE/);
});

describe('create_firewall_preset', () => {
  it('allow-web makes a rule for each port, for the given source (#259)', async () => {
    const t = setup('26.7');
    await t.call('create_firewall_preset', { preset: 'allow-web', interface: 'lan', source: '192.0.2.0/24' });
    expect(t.created.map(r => [r.destination_port, r.source_net, r.description])).toEqual([
      ['80', '192.0.2.0/24', 'Allow HTTP traffic'], ['443', '192.0.2.0/24', 'Allow HTTPS traffic']]);
  });
});
