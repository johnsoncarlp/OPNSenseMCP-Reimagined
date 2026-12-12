// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * Source/destination negation on create/update.
 *
 * "Allow <net> to the Internet" is written in OPNsense as destination =
 * <alias of local networks> with destination_not = 1. Without a way to set
 * the flag, a rule meant for Internet-bound traffic silently matches only
 * local traffic, and the intended flow falls through to the default deny.
 */
import { describe, it, expect, jest } from '@jest/globals';
import { FirewallRuleResource } from '../../../src/resources/firewall/rule.js';

function fakeClient(existingRule: Record<string, any> = {}) {
  return {
    get: jest.fn(async (path: string) =>
      path.startsWith('/firewall/filter/getRule/') ? { rule: existingRule } : {}
    ),
    post: jest.fn(async (path: string) =>
      path === '/firewall/filter/addRule' ? { result: 'saved', uuid: 'new-uuid' } : { status: 'ok' }
    ),
  };
}

// create() applies, then re-lists and re-reads the rule to verify it with
// retries and delays; only the addRule payload matters here.
function resourceFor(client: ReturnType<typeof fakeClient>) {
  const r = new FirewallRuleResource(client as any);
  jest.spyOn(r, 'applyChanges').mockResolvedValue(undefined);
  jest.spyOn(r, 'getAllRules').mockResolvedValue([]);
  jest.spyOn(r, 'get').mockResolvedValue(null);
  return r;
}

const baseRule = {
  enabled: '1',
  action: 'pass',
  interface: 'lan',
  direction: 'in',
  ipprotocol: 'inet',
  protocol: 'TCP',
  source_net: 'lan',
  destination_net: 'local_nets',
};

describe('create(): source_not / destination_not', () => {
  it('sends destination_not=1 when asked', async () => {
    const client = fakeClient();
    await resourceFor(client).create({ ...baseRule, destination_not: '1' });

    const add = client.post.mock.calls.find(([p]) => p === '/firewall/filter/addRule')!;
    expect(add[1].rule.destination_not).toBe('1');
    expect(add[1].rule.source_not).toBe('0');
  });

  it('defaults both flags to "0" so existing callers keep their meaning', async () => {
    const client = fakeClient();
    await resourceFor(client).create(baseRule);

    const add = client.post.mock.calls.find(([p]) => p === '/firewall/filter/addRule')!;
    expect(add[1].rule.source_not).toBe('0');
    expect(add[1].rule.destination_not).toBe('0');
  });
});

describe('update(): sends only the changed fields', () => {
  it('sends destination_not alone; setRule keeps the rest of the stored rule', async () => {
    const client = fakeClient({
      ...baseRule,
      protocol: { TCP: { value: 'TCP', selected: 1 }, UDP: { value: 'UDP', selected: 0 } },
      source_not: '0',
      destination_not: '0',
      audit: '',   // returned by getRule since 26.x; setRule answers HTTP 500 if it is sent back
    });
    await new FirewallRuleResource(client as any).update('0b5c6f2e-1d1a-4c3e-9f00-0000000000a1', { destination_not: '1' });

    const set = client.post.mock.calls.find(([p]) => p === '/firewall/filter/setRule/0b5c6f2e-1d1a-4c3e-9f00-0000000000a1')!;
    expect(set[1]).toEqual({ rule: { destination_not: '1' } });
  });
});

describe('create() in dry-run mode', () => {
  it('reports the dry run instead of failing for lack of a uuid, and applies nothing', async () => {
    const client = { get: jest.fn(), post: jest.fn(async () => ({ result: 'dry-run', dryRun: true })) };
    const r = resourceFor(client as any);
    expect(await r.create(baseRule)).toEqual({ uuid: '(dry run: nothing created)', success: true });
    expect(r.applyChanges).not.toHaveBeenCalled();
  });
});
