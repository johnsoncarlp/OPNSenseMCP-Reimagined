// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { FirewallRuleResource } from '../../../src/resources/firewall/rule.js';

describe('FirewallRuleResource.applyChanges', () => {
  it('posts filter/apply once with a JSON body, and nothing else', async () => {
    const client = { post: jest.fn(async () => ({ status: 'OK\n\n' })) };
    await new FirewallRuleResource(client as any).applyChanges();
    expect(client.post.mock.calls).toEqual([['/firewall/filter/apply', {}]]);
  });

  it('throws when the reload reports a failure', async () => {
    const client = { post: jest.fn(async () => ({ status: 'error' })) };
    await expect(new FirewallRuleResource(client as any).applyChanges()).rejects.toThrow(/failed/);
  });

  it('accepts a dry-run response', async () => {
    const client = { post: jest.fn(async () => ({ result: 'dry-run', dryRun: true })) };
    await expect(new FirewallRuleResource(client as any).applyChanges()).resolves.toMatchObject({ dryRun: true });
  });
});
