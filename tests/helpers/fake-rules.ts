// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// A stand-in for OPNsense's rule store: keeps rules as firewall/filter does,
// with the priority group it works out from the interfaces, a new rule at the
// end, and its refusals. For featureHarness({ api: fakeRules(...).api }).
import type { ApiReplies } from './feature-harness.js';

export const id = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
/** Interfaces; a group has `group`: its own sequence, which OPNsense adds to 300000. */
const INTERFACES: Record<string, { value: string; group?: number }> = {
  wan: { value: 'WAN' }, lan: { value: 'LAN' }, opt1: { value: 'DMZ' }, opt2: { value: 'Guest net' }, opt3: { value: 'Twin' }, opt4: { value: 'twin' },
  trusted: { value: 'trusted', group: 0 }, iot: { value: 'iot', group: 5 },
};
export const CATEGORIES: Record<string, string> = { [id(901)]: 'web', [id(902)]: 'temporary' };

type Stored = Record<string, string>;
const options = (all: Record<string, string>, chosen: string) => Object.fromEntries(
  Object.entries(all).map(([k, value]) => [k, { value, selected: chosen.split(',').includes(k) ? 1 : 0 }]));

export function fakeRules(initial: Array<[n: number, iface: string, sequence: number]> = [], opts: { ignoreSequence?: boolean; noCategories?: boolean } = {}) {
  const rules: Record<string, Stored> = {};
  for (const [n, iface, sequence] of initial) rules[id(n)] = { interface: iface, sequence: String(sequence), description: `rule ${n}`, ipprotocol: 'inet', enabled: '1' };
  const group = (r: Stored) => {
    const list = r.interface.split(',').filter(Boolean);
    if (list.length !== 1) return '200000';
    const g = INTERFACES[list[0]]?.group;
    return String(g === undefined ? 400000 : 300000 + g);
  };
  const shown = (r: Stored) => ({
    ...r, prio_group: group(r),
    interface: options(Object.fromEntries(Object.entries(INTERFACES).map(([k, v]) => [k, v.value])), r.interface),
    ipprotocol: options({ inet: 'IPv4', inet6: 'IPv6', inet46: 'IPv4+IPv6' }, r.ipprotocol ?? 'inet'),
    categories: opts.noCategories ? [] : options(CATEGORIES, r.categories ?? ''),
  });
  const refusal = (r: Stored) => {
    const wrong = (r.interface ?? '').split(',').filter(Boolean).find(i => !INTERFACES[i]);
    return wrong ? { result: 'failed', validations: { 'rule.interface': `option [${wrong}] not in list` } } : null;
  };
  const api: ApiReplies = {
    'GET /firewall/filter/get': () => ({ filter: { rules: { rule: Object.fromEntries(Object.entries(rules).map(([k, r]) => [k, shown(r)])) } } }),
    'GET /firewall/filter/getRule': () => ({ rule: shown({ interface: '', sequence: '1' }) }),
    'POST /firewall/filter/addRule': (body: any) => {
      const uuid = id(100);
      const end = Math.max(1, ...Object.values(rules).map(r => Number(r.sequence))) + 100;
      const bad = refusal(body.rule);
      if (bad) return bad;
      rules[uuid] = { sequence: String(end), ...body.rule };
      return { result: 'saved', uuid };
    },
    'POST /firewall/filter/apply': { status: 'OK\n\n' },
  };
  for (const n of [...initial.map(r => r[0]), 100]) {
    api[`GET /firewall/filter/getRule/${id(n)}`] = () => rules[id(n)] ? { rule: shown(rules[id(n)]) } : [];
    api[`POST /firewall/filter/setRule/${id(n)}`] = (body: any) => {
      const next = { ...rules[id(n)], ...body.rule };
      const bad = refusal(next);
      if (bad) return bad;
      if (opts.ignoreSequence) delete next.sequence;
      rules[id(n)] = { ...rules[id(n)], ...next };
      return { result: 'saved' };
    };
  }
  /** The rules in the order pf evaluates them, by number. */
  const order = () => Object.entries(rules)
    .sort(([, a], [, b]) => Number(group(a)) - Number(group(b)) || Number(a.sequence) - Number(b.sequence))
    .map(([uuid]) => Number(uuid.slice(-12)));
  return { api, rules, order };
}
