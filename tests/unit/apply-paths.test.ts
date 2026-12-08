import { describe, it, expect, vi } from 'vitest';
import { FirewallRuleResource } from '../../src/resources/firewall/rule.js';
import { RoutingDiagnosticsResource } from '../../src/resources/diagnostics/routing.js';

describe('FirewallRuleResource.applyChanges', () => {
  it('posts filter/apply once with a JSON body, and nothing else', async () => {
    const client = { post: vi.fn(async () => ({ status: 'OK\n\n' })) };
    await new FirewallRuleResource(client as any).applyChanges();
    expect(client.post.mock.calls).toEqual([['/firewall/filter/apply', {}]]);
  });

  it('throws when the reload reports a failure', async () => {
    const client = { post: vi.fn(async () => ({ status: 'error' })) };
    await expect(new FirewallRuleResource(client as any).applyChanges()).rejects.toThrow(/failed/);
  });

  it('accepts a dry-run response', async () => {
    const client = { post: vi.fn(async () => ({ result: 'dry-run', dryRun: true })) };
    await expect(new FirewallRuleResource(client as any).applyChanges()).resolves.toMatchObject({ dryRun: true });
  });
});

describe('RoutingDiagnosticsResource.isPrivateNet', () => {
  it.each(['10.1.2.0/24', '192.168.200.0/24', '172.16.0.0/12', '172.31.5.1', 'fd37:c750::/48', 'any,10.0.0.0/8'])('%s is private', (n) => {
    expect(RoutingDiagnosticsResource.isPrivateNet(n)).toBe(true);
  });
  it.each(['any', '8.8.8.8', '172.32.0.0/16', 'local_nets', '2001:db8::/32', undefined])('%s is not', (n) => {
    expect(RoutingDiagnosticsResource.isPrivateNet(n as any)).toBe(false);
  });
});
