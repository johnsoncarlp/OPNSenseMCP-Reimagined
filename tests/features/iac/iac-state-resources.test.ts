// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// After an IaC apply the deployment state must hold the resources that were
// changed, with their outputs, so a later destroy can find them. Uses a
// temporary directory, never ~/.opnsense-mcp.
import { describe, it, expect, jest, beforeEach, afterEach } from '@jest/globals';
import { promises as fs } from 'fs';
import os from 'os';
import path from 'path';
import { ResourceStateStore } from '../../../src/state/store.js';
import { ExecutionEngine } from '../../../src/execution/engine.js';
import { VlanResource } from '../../../src/resources/network/vlan-iac.js';

const UUID = '0b6c1a52-1f0e-4c38-9a1d-6f1e2d3c4b5a';
let dir: string;

beforeEach(async () => { dir = await fs.mkdtemp(path.join(os.tmpdir(), 'opnsense-mcp-iac-state-')); });
afterEach(async () => { await fs.rm(dir, { recursive: true, force: true }); });

const plan = (changes: any[]) => ({
  id: 'plan-1', name: 'lab', summary: { create: 0, update: 0, delete: 0, replace: 0 },
  executionWaves: [{ wave: 1, estimatedTime: 1, changes }],
});
const vlan = (id: string, tag: number) => new VlanResource(id, id, { interface: 'igb1', tag, pcp: 0, enabled: true });
const executed = (type: string, resourceId: string, outputs?: Record<string, any>) =>
  ({ changeId: `${type}-${resourceId}`, resourceId, type, status: 'success', outputs, duration: 0 });

describe('IaC deployment state', () => {
  it('records created resources with properties and outputs, on disk', async () => {
    const store = new ResourceStateStore({ directory: dir });
    const p = plan([{ type: 'create', resource: vlan('guest', 100) }, { type: 'create', resource: vlan('iot', 200) }]);
    await store.updateDeploymentState('lab', { success: true, executedChanges: [executed('create', 'guest', { uuid: UUID })] }, p);

    const saved = await new ResourceStateStore({ directory: dir }).getDeployment('lab');
    expect(Object.keys(saved!.resources)).toEqual(['guest']);       // iot did not run
    expect(saved!.resources.guest).toMatchObject({
      id: 'guest', type: 'opnsense:network:vlan', properties: { interface: 'igb1', tag: 100 }, outputs: { uuid: UUID },
    });
  });

  it('removes deleted resources and keeps the others', async () => {
    const store = new ResourceStateStore({ directory: dir });
    await store.updateDeploymentState('lab', { executedChanges: [executed('create', 'guest', { uuid: UUID }), executed('create', 'iot', { uuid: 'u2' })] },
      plan([{ type: 'create', resource: vlan('guest', 100) }, { type: 'create', resource: vlan('iot', 200) }]));
    const entry = (await store.getDeployment('lab'))!.resources.iot;
    await store.updateDeploymentState('lab', { executedChanges: [executed('delete', 'iot')] }, plan([{ type: 'delete', resource: entry }]));

    expect(Object.keys((await store.getDeployment('lab'))!.resources)).toEqual(['guest']);
  });

  it('ignores failed changes', async () => {
    const store = new ResourceStateStore({ directory: dir });
    await store.updateDeploymentState('lab', { executedChanges: [{ ...executed('create', 'guest'), status: 'failed' }] },
      plan([{ type: 'create', resource: vlan('guest', 100) }]));
    expect((await store.getDeployment('lab'))!.resources).toEqual({});
  });
});

describe('ExecutionEngine logs', () => {
  it('carries only the current run in each result', async () => {
    const client = { post: jest.fn(async () => ({ result: 'saved', uuid: UUID, status: 'ok' })) } as any;
    const engine = new ExecutionEngine(client);
    const first = await engine.execute(plan([{ type: 'create', resource: vlan('guest', 100) }]) as any);
    const second = await engine.execute(plan([{ type: 'create', resource: vlan('iot', 200) }]) as any);
    expect(second.logs.length).toBe(first.logs.length);
    expect(second.logs.some(l => /guest/.test(l.message))).toBe(false);
  });
});
