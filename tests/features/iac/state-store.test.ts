// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * ResourceStateStore keeps IaC deployment state as one JSON file per
 * deployment. These tests use a temporary directory, never ~/.opnsense-mcp.
 */
import { describe, it, expect, beforeEach, afterEach } from '@jest/globals';
import { promises as fs } from 'fs';
import os from 'os';
import path from 'path';
import { ResourceStateStore } from '../../../src/state/store.js';

let dir: string;

beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'opnsense-mcp-state-'));
});

afterEach(async () => {
  await fs.rm(dir, { recursive: true, force: true });
});

describe('ResourceStateStore', () => {
  it('lists nothing before the first save, and does not need the directory to exist', async () => {
    const store = new ResourceStateStore({ directory: path.join(dir, 'not-yet') });
    expect(await store.listDeployments()).toEqual([]);
    expect(await store.getDeployment('lab')).toBeNull();
    expect(await store.loadDeployment('lab')).toBeNull();
  });

  it('creates a deployment on disk and reads it back from a fresh store', async () => {
    const store = new ResourceStateStore({ directory: dir });
    const created = await store.createDeployment('lab-vlans', 'lab-vlans');
    expect(created.resources).toEqual({});
    expect(created.checkpoints).toEqual([]);

    expect(await store.listDeployments()).toEqual(['lab-vlans']);

    const fresh = new ResourceStateStore({ directory: dir });
    const loaded = await fresh.getDeployment('lab-vlans');
    expect(loaded).toMatchObject({ id: 'lab-vlans', name: 'lab-vlans' });
  });

  it('bumps the version and updatedAt on every save', async () => {
    const store = new ResourceStateStore({ directory: dir });
    const d = await store.createDeployment('lab', 'lab');
    const v = d.version;
    await store.saveDeployment(d);
    const onDisk = JSON.parse(await fs.readFile(path.join(dir, 'lab.json'), 'utf8'));
    expect(onDisk.version).toBe(v + 1);
    expect(typeof onDisk.updatedAt).toBe('string');
  });

  it('deletes a deployment, and deleting a missing one is not an error', async () => {
    const store = new ResourceStateStore({ directory: dir });
    await store.createDeployment('lab', 'lab');
    await store.deleteDeployment('lab');
    expect(await store.listDeployments()).toEqual([]);
    await expect(store.deleteDeployment('lab')).resolves.toBeUndefined();
  });

  it('keeps plans in memory by id', async () => {
    const store = new ResourceStateStore({ directory: dir });
    expect(await store.getPlan('p1')).toBeNull();
    await store.storePlan({ id: 'p1', changes: [] });
    expect(await store.getPlan('p1')).toEqual({ id: 'p1', changes: [] });
    // Plans are not written to disk.
    expect(await fs.readdir(dir)).toEqual([]);
  });
});

describe('ResourceStateStore deployment names stay inside the state directory', () => {
  // State dir is <tmp>/a/state; settings.json sits two levels up, as
  // ~/.claude/settings.json does from ~/.opnsense-mcp/state.
  let stateDir: string;
  let outside: string;
  beforeEach(async () => {
    stateDir = path.join(dir, 'a', 'state');
    await fs.mkdir(stateDir, { recursive: true });
    outside = path.join(dir, 'settings.json');
    await fs.writeFile(outside, '{"keep":true}');
  });

  const traversal = ['../../settings', '../settings', '/tmp/x', 'a/b', '..', '.hidden', '', 'x'.repeat(65)];

  it.each(traversal)('createDeployment(%j) refuses to write outside the directory', async (name) => {
    const store = new ResourceStateStore({ directory: stateDir });
    await expect(store.createDeployment(name, name)).rejects.toThrow(/Invalid deployment name/);
    expect(await fs.readFile(outside, 'utf8')).toBe('{"keep":true}');
  });

  it.each(traversal)('deleteDeployment(%j) refuses to delete outside the directory', async (name) => {
    const store = new ResourceStateStore({ directory: stateDir });
    await expect(store.deleteDeployment(name)).rejects.toThrow(/Invalid deployment name/);
    expect(await fs.readFile(outside, 'utf8')).toBe('{"keep":true}');
  });

  it('loadDeployment of a traversal name reads nothing', async () => {
    const store = new ResourceStateStore({ directory: stateDir });
    expect(await store.loadDeployment('../../settings')).toBeNull();
  });

  it('updateDeploymentState with a traversal name (apply path) writes nothing outside', async () => {
    const store = new ResourceStateStore({ directory: stateDir });
    await expect(store.updateDeploymentState('../../settings', { resources: [] })).rejects.toThrow(/Invalid deployment name/);
    expect(await fs.readFile(outside, 'utf8')).toBe('{"keep":true}');
  });

  it('accepts ordinary names', async () => {
    const store = new ResourceStateStore({ directory: stateDir });
    await store.createDeployment('lab-vlans_2026.1', 'lab-vlans_2026.1');
    expect(await store.listDeployments()).toEqual(['lab-vlans_2026.1']);
  });
});
