// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// The IaC execution engine against a mocked API client: the paths it calls
// (relative to the client's /api base), the apply after each change, and
// the OPNsense uuid it records and later uses for updates and deletes.
import { describe, it, expect, jest } from '@jest/globals';
import { ExecutionEngine } from '../../../src/execution/engine.js';
import { VlanResource } from '../../../src/resources/network/vlan-iac.js';
import { FirewallRuleResource } from '../../../src/resources/firewall/rule-iac.js';

const UUID = '0b6c1a52-1f0e-4c38-9a1d-6f1e2d3c4b5a';

function mockClient(answer: (path: string) => any = () => ({})) {
  const post = jest.fn(async (path: string, _body?: unknown) => answer(path));
  return { post } as any;
}

const okAnswer = (path: string) =>
  /\/add(Item|Rule)$/.test(path) ? { result: 'saved', uuid: UUID }
  : /\/set(Item|Rule)\//.test(path) ? { result: 'saved' }
  : /\/del(Item|Rule)\//.test(path) ? { result: 'deleted' }
  : { status: 'ok' };

const plan = (changes: any[]) => ({
  id: 'plan-1', name: 'test', summary: { create: 0, update: 0, delete: 0, replace: 0 },
  executionWaves: [{ wave: 1, estimatedTime: 1, changes }],
});

const vlan = () => new VlanResource('guest', 'Guest', { interface: 'igb1', tag: 100, description: 'Guest', pcp: 0, enabled: true });
const rule = () => new FirewallRuleResource('allow-dns', 'Allow DNS', {
  enabled: true, action: 'pass', interface: 'lan', direction: 'in', ipprotocol: 'inet', protocol: 'udp',
  source: 'lan_net', destination: '192.0.2.53', destinationPort: '53', log: false, quick: true,
});

describe('ExecutionEngine', () => {
  it('creates a VLAN without a doubled /api prefix, applies it and records its uuid', async () => {
    const client = mockClient(okAnswer);
    const result = await new ExecutionEngine(client).execute(plan([{ type: 'create', resource: vlan() }]) as any);

    expect(result.success).toBe(true);
    expect(client.post.mock.calls.map((c: any[]) => c[0])).toEqual([
      '/interfaces/vlan_settings/addItem',
      '/interfaces/vlan_settings/reconfigure',
    ]);
    expect(result.executedChanges[0].outputs?.uuid).toBe(UUID);
  });

  it('creates a firewall rule and applies the filter', async () => {
    const client = mockClient(okAnswer);
    const result = await new ExecutionEngine(client).execute(plan([{ type: 'create', resource: rule() }]) as any);

    expect(result.success).toBe(true);
    expect(client.post.mock.calls.map((c: any[]) => c[0])).toEqual(['/firewall/filter/addRule', '/firewall/filter/apply']);
    expect(client.post.mock.calls[1][1]).toEqual({});
  });

  it('deletes by the recorded OPNsense uuid, not the IaC id', async () => {
    const client = mockClient(okAnswer);
    const entry = { id: 'guest', type: 'opnsense:network:vlan', name: 'Guest', outputs: { uuid: UUID } };
    const result = await new ExecutionEngine(client).execute(plan([{ type: 'delete', resource: entry }]) as any);

    expect(result.success).toBe(true);
    expect(client.post.mock.calls[0][0]).toBe(`/interfaces/vlan_settings/delItem/${UUID}`);
  });

  it('updates by the uuid recorded on the previous state', async () => {
    const client = mockClient(okAnswer);
    const before = { id: 'allow-dns', type: 'opnsense:firewall:rule', outputs: { uuid: UUID } };
    const result = await new ExecutionEngine(client).execute(plan([{ type: 'update', resource: rule(), before }]) as any);

    expect(result.success).toBe(true);
    expect(client.post.mock.calls[0][0]).toBe(`/firewall/filter/setRule/${UUID}`);
  });

  it('fails a delete that has no recorded uuid instead of guessing', async () => {
    const client = mockClient(okAnswer);
    const entry = { id: 'guest', type: 'opnsense:network:vlan', outputs: {} };
    const result = await new ExecutionEngine(client).execute(plan([{ type: 'delete', resource: entry }]) as any);

    expect(result.success).toBe(false);
    expect(result.failedChanges?.[0].error).toMatch(/No OPNsense uuid/);
    expect(client.post).not.toHaveBeenCalled();
  });

  it('fails a create that OPNsense refuses', async () => {
    const client = mockClient(() => ({ result: 'failed', validations: { 'vlan.tag': 'in use' } }));
    const result = await new ExecutionEngine(client).execute(plan([{ type: 'create', resource: vlan() }]) as any);

    expect(result.success).toBe(false);
    expect(result.failedChanges?.[0].error).toMatch(/in use/);
  });
});
