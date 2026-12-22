// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Listing firewall rules must not hide API failures: a 403 or a timeout is
// an error, not "0 rules", and never an answer from a stale cache.
import { describe, it, expect, jest } from '@jest/globals';
import { FirewallRuleResource } from '../../../src/resources/firewall/rule.js';
import { OPNSenseAPIError } from '../../../src/api/client.js';

const UUID = '0b6c1a52-1f0e-4c38-9a1d-6f1e2d3c4b5a';
const denied = () => new OPNSenseAPIError('Forbidden', 403);
const ruleTree = { filter: { rules: { rule: { [UUID]: { enabled: '1', sequence: '1', description: 'allow dns' } } } } };

function client(get: (path: string) => any, post: (path: string) => any = () => { throw denied(); }) {
  return {
    get: jest.fn(async (p: string) => get(p)),
    get search() { return this.post; },
    post: jest.fn(async (p: string) => post(p)),
  } as any;
}

describe('FirewallRuleResource.list', () => {
  it('returns the rules filter/get answers with', async () => {
    const rules = await new FirewallRuleResource(client(() => ruleTree)).list();
    expect(rules.map(r => r.uuid)).toEqual([UUID]);
  });

  it('reports the error when every endpoint fails, instead of an empty list', async () => {
    await expect(new FirewallRuleResource(client(() => { throw denied(); })).list()).rejects.toThrow(/Forbidden/);
  });

  it('does not answer from the cache after a failure', async () => {
    let fail = false;
    const c = client(() => { if (fail) throw denied(); return ruleTree; });
    const resource = new FirewallRuleResource(c);
    expect(await resource.list()).toHaveLength(1);   // fills the cache
    fail = true;
    await expect(resource.list()).rejects.toThrow(/Forbidden/);
  });

  it('falls back to searchRule when filter/get fails', async () => {
    const c = client(p => {
      if (p === '/firewall/filter/get') throw new OPNSenseAPIError('Endpoint not found', 404);
      return {};
    }, () => ({ rows: [{ uuid: UUID, description: 'legacy' }] }));
    const rules = await new FirewallRuleResource(c).list();
    expect(rules.map(r => r.description)).toEqual(['legacy']);
  });

  it('still answers "no rules" when filter/get works and has none', async () => {
    const c = client(p => { if (p === '/firewall/filter/get') return { filter: { rules: {} } }; throw denied(); });
    expect(await new FirewallRuleResource(c).list()).toEqual([]);
  });

  // rule_stats answers with counters; they were once read as a rule "pass any to any" (#172).
  it('does not make up a rule from the rule statistics', async () => {
    const c = client(
      p => (p === '/firewall/filter/get' ? { filter: { rules: { rule: [] } } }
        : { status: 'ok', stats: { '02f4bab031b57d1e30553ce08e0ec131': { pf_rules: 2, evaluations: 4 } } }),
      () => ({ rows: [] }));
    expect(await new FirewallRuleResource(c).list()).toEqual([]);
  });
});

describe('FirewallRuleResource.get', () => {
  it('reports an API error instead of "not found"', async () => {
    await expect(new FirewallRuleResource(client(() => { throw denied(); })).get(UUID)).rejects.toThrow(/Forbidden/);
  });

  it('returns null when OPNsense has no such rule', async () => {
    expect(await new FirewallRuleResource(client(() => ({}))).get(UUID)).toBeNull();
  });
});

describe('FirewallRuleResource.list when every source fails or has nothing (#96)', () => {
  it('reports the error when filter/get and searchRule are denied', async () => {
    const c = client(p => {
      if (p === '/firewall/filter/get') throw denied();
      return {};
    });   // post (searchRule) is denied by default
    await expect(new FirewallRuleResource(c).list()).rejects.toThrow(/Forbidden/);
  });

  it('reports the error when filter/get is denied and searchRule answers with no rules', async () => {
    const c = client(p => {
      if (p === '/firewall/filter/get') throw denied();
      return { rows: [] };
    }, () => ({ rows: [] }));
    await expect(new FirewallRuleResource(c).list()).rejects.toThrow(/Forbidden/);
  });
});
