// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Where a rule ends up: sequence (#150), floating rules and several
// interfaces (#151), interface names (#210) and moving rules (#39).
import { describe, it, expect } from '@jest/globals';
import rules from '../../../src/features/firewall-rules.js';
import { isRightBefore, planMove, withChanges, type PlacedRule } from '../../../src/resources/firewall/rule-move.js';
import { featureHarness } from '../../helpers/feature-harness.js';
import { fakeRules, id } from '../../helpers/fake-rules.js';

const NEW = { action: 'block', direction: 'in', protocol: 'any', source: 'any', destination: 'any' };
const writes = (fw: ReturnType<typeof featureHarness>) => fw.requests.filter(r => r.method === 'POST');

describe('create_firewall_rule', () => {
  const create = async (args: Record<string, unknown>, existing: Parameters<typeof fakeRules>[0] = [[1, 'lan', 100]]) => {
    const store = fakeRules(existing);
    const fw = featureHarness(rules, { api: store.api });
    return { store, fw, text: await fw.text('create_firewall_rule', { ...NEW, ...args }) };
  };

  it('puts the rule at the given sequence and says where it is', async () => {
    const { store, text } = await create({ interface: 'lan', sequence: 5 });
    expect(store.rules[id(100)].sequence).toBe('5');
    expect(store.order()).toEqual([100, 1]);
    expect(text).toContain('Place: interface tier, sequence 5, on lan.');
  });

  it('leaves the sequence to OPNsense when it is not given, and reports the one it got', async () => {
    const { fw, text } = await create({ interface: 'lan' });
    expect(writes(fw)[0].body.rule).not.toHaveProperty('sequence');
    expect(text).toContain('Place: interface tier, sequence 200, on lan.');
  });

  it.each([0, 1000000, 1.5])('refuses sequence %s and sends nothing', async sequence => {
    const { fw, text } = await create({ interface: 'lan', sequence });
    expect(text).toMatch(/whole number from 1 to 999999/);
    expect(writes(fw)).toEqual([]);
  });

  it('creates a floating rule on every interface, ahead of the others', async () => {
    const { store, text } = await create({ floating: true, quick: false, direction: 'any' });
    expect(store.rules[id(100)]).toMatchObject({ interface: '', quick: '0', direction: 'any' });
    expect(store.order()).toEqual([100, 1]);
    expect(text).toContain('Place: floating tier, sequence 200, on every interface.');
  });

  it('stores several interfaces, which makes the rule floating', async () => {
    const { store, text } = await create({ interface: ['lan', 'DMZ'] });
    expect(store.rules[id(100)].interface).toBe('lan,opt1');
    expect(text).toContain('Place: floating tier, sequence 200, on lan, opt1.');
  });

  it('knows a rule on an interface group, whatever the order of the group', async () => {
    expect((await create({ interface: 'trusted' })).text).toContain('Place: group tier');
    expect((await create({ interface: 'iot' })).text).toContain('Place: group tier');
  });

  it.each([
    [{}, /interface is required, or floating: true/],
    [{ interface: [] }, /leave it out and set floating to true/],
    [{ interface: [' '] }, /leave it out and set floating to true/],
    [{ interface: 'lan', floating: true }, /no floating rule on one interface/],
    [{ interface: ['lan', 'opt1'], floating: false }, /exactly one interface/],
    [{ floating: false }, /exactly one interface/],
    [{ interface: 'dmz2' }, /There is no interface "dmz2"\. Known: wan \(WAN\), lan \(LAN\), opt1 \(DMZ\)/],
    [{ interface: 'TWIN' }, /More than one interface is called "TWIN"/],
    [{ interface: 'lan', categories: ['nope'] }, /There is no category "nope"\. Known: web, temporary/],
  ])('refuses %j and sends nothing: a forgotten interface must not become a rule everywhere', async (args, message) => {
    const { fw, text } = await create(args);
    expect(text).toMatch(message);
    expect(writes(fw)).toEqual([]);
  });

  it.each([['opt2', 'opt2'], ['Guest net', 'opt2'], ['guest NET', 'opt2'], ['LAN', 'lan']])('finds interface %s', async (name, stored) => {
    expect((await create({ interface: name })).store.rules[id(100)].interface).toBe(stored);
  });

  it('puts categories on the rule by name', async () => {
    const { store } = await create({ interface: 'lan', categories: ['Web', 'temporary'] });
    expect(store.rules[id(100)].categories).toBe(`${id(901)},${id(902)}`);
  });

  it('says there are no categories when OPNsense has none', async () => {
    const fw = featureHarness(rules, { api: fakeRules([], { noCategories: true }).api });
    expect(await fw.text('create_firewall_rule', { ...NEW, interface: 'lan', categories: ['web'] })).toMatch(/There is no category "web"\. Known: none/);
  });

  it('claims no place in a dry run', async () => {
    const store = fakeRules([]);
    const fw = featureHarness(rules, { api: store.api, dryRun: true });
    expect(await fw.text('create_firewall_rule', { ...NEW, floating: true })).not.toContain('Place:');
    expect(store.rules).toEqual({});
  });
});

describe('create_firewall_preset', () => {
  it('also takes an interface by description', async () => {
    const store = fakeRules([]);
    const text = await featureHarness(rules, { api: store.api }).text('create_firewall_preset', { preset: 'block-all', interface: 'DMZ' });
    expect(store.rules[id(100)].interface).toBe('opt1');
    expect(text).toContain('Place: interface tier');
  });
});

describe('update_firewall_rule', () => {
  const update = async (args: Record<string, unknown>) => {
    const store = fakeRules([[1, 'lan', 100], [2, 'lan', 200]]);
    const fw = featureHarness(rules, { api: store.api });
    return { store, fw, text: await fw.text('update_firewall_rule', { uuid: id(2), ...args }) };
  };

  it('sends only the new sequence and reports the place', async () => {
    const { store, fw, text } = await update({ sequence: 50 });
    expect(writes(fw)[0].body).toEqual({ rule: { sequence: '50' } });
    expect(store.order()).toEqual([2, 1]);
    expect(text).toContain('Place: interface tier, sequence 50, on lan.');
  });

  it('makes a rule floating, and puts it back on one interface', async () => {
    const all = await update({ floating: true });
    expect(all.store.rules[id(2)].interface).toBe('');
    expect(all.text).toContain('floating tier, sequence 200, on every interface');
    expect((await update({ interface: ['wan', 'DMZ'] })).store.rules[id(2)].interface).toBe('wan,opt1');
    expect((await update({ interface: 'DMZ', floating: false })).text).toContain('Place: interface tier, sequence 200, on opt1.');
  });

  it('leaves the interfaces alone when they are not given', async () => {
    const { fw } = await update({ description: 'x' });
    expect(writes(fw)[0].body).toEqual({ rule: { description: 'x' } });
  });

  it('takes all categories off with an empty list', async () => {
    expect(writes((await update({ categories: [] })).fw)[0].body).toEqual({ rule: { categories: '' } });
  });
});

describe('move_firewall_rule', () => {
  const move = async (existing: Parameters<typeof fakeRules>[0], uuid: number, before: number, opts: { dryRun?: boolean; ignoreSequence?: boolean } = {}) => {
    const store = fakeRules(existing, opts);
    const fw = featureHarness(rules, { api: store.api, dryRun: opts.dryRun });
    const text = await fw.text('move_firewall_rule', { uuid: id(uuid), before: id(before) });
    return { store, fw, text, sent: writes(fw).map(r => r.path.split('/')[3]) };
  };

  it('uses the gap, so only the moved rule changes', async () => {
    const { store, text, sent } = await move([[1, 'lan', 100], [2, 'lan', 200], [3, 'lan', 300]], 3, 2);
    expect(store.order()).toEqual([1, 3, 2]);
    expect(store.rules[id(3)].sequence).toBe('150');
    expect(sent).toEqual(['setRule', 'apply']);
    expect(text).toContain('its sequence is 150.');
    expect(text).not.toContain('other rule');
  });

  it('makes room when there is none, and says how many rules were renumbered', async () => {
    const { store, text } = await move([[1, 'lan', 1], [2, 'lan', 2], [3, 'lan', 3], [4, 'lan', 500]], 4, 1);
    expect(store.order()).toEqual([4, 1, 2, 3]);
    expect(text).toContain('3 other rules got a higher sequence');
  });

  it('leaves other tiers and interface groups out of it', async () => {
    const { store } = await move([[1, 'lan', 1], [2, 'lan', 2], [8, '', 1], [9, 'iot', 1]], 2, 1);
    expect(store.order()).toEqual([8, 9, 2, 1]);
    expect(store.rules[id(8)].sequence).toBe('1');
  });

  it('changes nothing when the rule is already there', async () => {
    const { text, sent } = await move([[1, 'lan', 100], [2, 'lan', 200]], 1, 2);
    expect(text).toContain('already comes right before');
    expect(sent).toEqual([]);
  });

  it.each([
    [[[1, 'lan', 1], [2, '', 1]], /interface tier and the other one in the floating tier/],
    [[[1, 'trusted', 1], [2, 'iot', 1]], /interface groups with a different order/],
  ] as Array<[Parameters<typeof fakeRules>[0], RegExp]>)('refuses to cross tiers and sends nothing', async (existing, message) => {
    const { text, sent } = await move(existing, 1, 2);
    expect(text).toMatch(message);
    expect(sent).toEqual([]);
  });

  it('refuses an unknown rule and the rule itself', async () => {
    expect((await move([[1, 'lan', 1]], 1, 7)).text).toMatch(/not found/);
    expect((await move([[1, 'lan', 1]], 1, 1)).text).toMatch(/the same rule/);
  });

  it('does not apply, and says so, when the rule did not end up there', async () => {
    const { text, sent } = await move([[1, 'lan', 100], [2, 'lan', 200]], 2, 1, { ignoreSequence: true });
    expect(text).toMatch(/not where it should be.*not applied, and the old sequences were saved back/);
    expect(sent).toEqual(['setRule', 'setRule']);
  });

  it('saves the old sequences back when a save fails with an error halfway (#225)', async () => {
    const store = fakeRules([[1, 'lan', 1], [2, 'lan', 2], [3, 'lan', 3], [4, 'lan', 500]]);
    let n = 0;
    const set = store.api[`POST /firewall/filter/setRule/${id(2)}`] as (b: any) => any;
    store.api[`POST /firewall/filter/setRule/${id(2)}`] = (b: any) => (n++ === 0 ? (() => { throw new Error('timeout'); })() : set(b));
    const fw = featureHarness(rules, { api: store.api });
    expect(await fw.text('move_firewall_rule', { uuid: id(4), before: id(1) })).toMatch(/failed: .*not applied, and the old sequences were saved back/);
    expect(store.order()).toEqual([1, 2, 3, 4]);
    expect(writes(fw).map(r => r.path.split('/')[3])).not.toContain('apply');
  });

  it('also puts back a save that reached OPNsense but timed out (#225)', async () => {
    const store = fakeRules([[1, 'lan', 1], [2, 'lan', 2], [3, 'lan', 3], [4, 'lan', 500]]);
    let n = 0;
    const set = store.api[`POST /firewall/filter/setRule/${id(2)}`] as (b: any) => any;
    store.api[`POST /firewall/filter/setRule/${id(2)}`] = (b: any) => { const r = set(b); if (n++ === 0) throw new Error('timeout'); return r; };
    const fw = featureHarness(rules, { api: store.api });
    expect(await fw.text('move_firewall_rule', { uuid: id(4), before: id(1) })).toMatch(/failed: .*not applied, and the old sequences were saved back/);
    expect(store.order()).toEqual([1, 2, 3, 4]);
    expect(writes(fw).map(r => r.path.split('/')[3])).not.toContain('apply');
  });

  it('moves before a rule that shares its number with a later one, and applies (#225)', async () => {
    const { store, sent } = await move([[1, 'lan', 100], [2, 'lan', 200], [3, 'lan', 200], [4, 'lan', 300]], 4, 2);
    expect(store.order()).toEqual([1, 4, 2, 3]);
    expect(sent).toContain('apply');
  });

  it('moves a rule that sits in the gap but has a tie after the target (#225)', async () => {
    const { store, sent } = await move([[1, 'lan', 100], [2, 'lan', 150], [3, 'lan', 200], [4, 'lan', 200]], 2, 3);
    expect(store.order()).toEqual([1, 2, 3, 4]);
    expect(sent).toContain('apply');
  });

  it('sends nothing in a dry run', async () => {
    const { store, text } = await move([[1, 'lan', 100], [2, 'lan', 200]], 2, 1, { dryRun: true });
    expect(text).toContain('Would have: Moved');
    expect(store.order()).toEqual([1, 2]);
  });
});

describe('planMove', () => {
  const list = (...sequences: number[]): PlacedRule[] => sequences.map((sequence, i) => ({ uuid: String(i), group: '400000', sequence }));

  it('keeps the other rules in order after every single request, for every pair', () => {
    // No ties: a tie has no order to keep.
    for (const start of [[1, 2, 3, 4, 5], [100, 200, 300, 400, 500], [1, 101, 102, 103, 900], [5, 14, 15, 24, 26]]) {
      for (let from = 0; from < 5; from++) for (let to = 0; to < 5; to++) {
        if (from === to) continue;
        const now = list(...start);
        const others = () => now.filter(r => r.uuid !== String(from)).sort((a, b) => a.sequence - b.sequence).map(r => r.uuid).join();
        const before = others();
        for (const c of planMove(now, String(from), String(to))) {
          now.find(r => r.uuid === c.uuid)!.sequence = c.sequence;
          expect(others()).toBe(before);
        }
        expect(new Set(now.map(r => r.sequence)).size).toBe(5);
        const order = [...now].sort((a, b) => a.sequence - b.sequence).map(r => r.uuid);
        expect(order.indexOf(String(from))).toBe(order.indexOf(String(to)) - 1);
      }
    }
  });

  it('separates rules that have the same number', () => {
    const now = list(100, 100, 100, 300);
    for (const c of planMove(now, '3', '1')) now.find(r => r.uuid === c.uuid)!.sequence = c.sequence;
    expect(now[3].sequence).toBeLessThan(now[1].sequence);
    expect(now[3].sequence).toBeGreaterThan(now[0].sequence);
  });

  it('puts the rule right before the target also when numbers are shared, for every pair (#225)', () => {
    for (const start of [[100, 200, 200, 300], [1, 1, 1, 2], [5, 5, 6, 6, 6], [100, 100, 100, 100], [10, 20, 20, 20, 999999]]) {
      for (let from = 0; from < start.length; from++) for (let to = 0; to < start.length; to++) {
        if (from === to) continue;
        const now = list(...start);
        let changes;
        try { changes = planMove(now, String(from), String(to)); } catch (e) { expect(String(e)).toMatch(/no room/); continue; }
        expect(isRightBefore(withChanges(now, changes), String(from), String(to))).toBe(true);
      }
    }
  });

  it('never lets two other rules trade places on the way, also with shared numbers', () => {
    // OPNsense sorts equal sequences by their order in the configuration: here, by uuid order in the list.
    const order = (rules: PlacedRule[], skip: string) => rules.map((r, i) => ({ r, i })).filter(x => x.r.uuid !== skip)
      .sort((a, b) => a.r.sequence - b.r.sequence || a.i - b.i).map(x => x.r.uuid).join();
    for (const start of [[100, 100, 200], [100, 200, 200, 300], [1, 1, 1, 2], [5, 5, 6, 6, 6], [25, 25, 40], [10, 20, 20, 20, 999999], [0, 300, 300, 301]]) {
      for (let from = 0; from < start.length; from++) for (let to = 0; to < start.length; to++) {
        if (from === to) continue;
        const now = list(...start);
        let plan;
        try { plan = planMove(now, String(from), String(to)); } catch { continue; }
        const want = order(withChanges(now, plan), String(from));
        for (const c of plan) {
          now.find(r => r.uuid === c.uuid)!.sequence = c.sequence;
          if (c.uuid !== String(from)) expect(`${start}: ${from}->${to}: ${order(now, String(from))}`).toBe(`${start}: ${from}->${to}: ${want}`);
        }
      }
    }
  });

  it('stops at the highest number OPNsense accepts', () => {
    expect(planMove(list(5, 999997, 999998), '0', '2')).toHaveLength(2);
    expect(() => planMove(list(5, 999998, 999999), '0', '2')).toThrow(/no room/);
  });
});
