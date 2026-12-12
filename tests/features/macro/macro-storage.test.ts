// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * MacroStorage keeps one JSON file per macro plus an index. These tests use
 * a temporary directory, never ~/.opnsense-mcp.
 */
import { describe, it, expect, beforeEach, afterEach } from '@jest/globals';
import { promises as fs } from 'fs';
import os from 'os';
import path from 'path';
import { MacroStorage } from '../../../src/macro/storage.js';
import type { MacroRecording } from '../../../src/macro/types.js';

let dir: string;

beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'opnsense-mcp-macros-'));
});

afterEach(async () => {
  await fs.rm(dir, { recursive: true, force: true });
});

function macro(id: string, name: string, updated: string, extra: Partial<MacroRecording['metadata']> = {}): MacroRecording {
  return {
    id,
    name,
    description: `${name} macro`,
    created: new Date('2026-01-01T00:00:00Z'),
    updated: new Date(updated),
    calls: [{ id: 'c1', timestamp: 0, method: 'GET', path: '/firewall/alias/searchItem' }],
    parameters: [],
    metadata: { category: 'firewall', tags: ['alias'], ...extra },
  };
}

const ID_A = '0b5c6f2e-1d1a-4c3e-9f00-000000000001';
const ID_B = '0b5c6f2e-1d1a-4c3e-9f00-000000000002';

describe('MacroStorage', () => {
  it('saves a macro and loads it back with Date fields', async () => {
    const storage = new MacroStorage(dir);
    await storage.save(macro(ID_A, 'List aliases', '2026-02-01T00:00:00Z'));

    const loaded = await storage.load(ID_A);
    expect(loaded?.name).toBe('List aliases');
    expect(loaded?.created).toBeInstanceOf(Date);
    expect(loaded?.updated.toISOString()).toBe('2026-02-01T00:00:00.000Z');
    expect(loaded?.calls).toHaveLength(1);
  });

  it('returns null for a macro that does not exist', async () => {
    expect(await new MacroStorage(dir).load(ID_A)).toBeNull();
  });

  it('lists macros newest first, through the index', async () => {
    const storage = new MacroStorage(dir);
    await storage.save(macro(ID_A, 'Older', '2026-02-01T00:00:00Z'));
    await storage.save(macro(ID_B, 'Newer', '2026-03-01T00:00:00Z'));

    expect((await storage.list()).map(m => m.id)).toEqual([ID_B, ID_A]);
    const index = JSON.parse(await fs.readFile(path.join(dir, 'index.json'), 'utf8'));
    expect(index.macros.map((m: any) => m.id)).toEqual([ID_B, ID_A]);
  });

  it('lists macros by scanning the directory when the index is missing', async () => {
    const storage = new MacroStorage(dir);
    await storage.save(macro(ID_A, 'Older', '2026-02-01T00:00:00Z'));
    await storage.save(macro(ID_B, 'Newer', '2026-03-01T00:00:00Z'));
    await fs.rm(path.join(dir, 'index.json'));

    expect((await storage.list()).map(m => m.id)).toEqual([ID_B, ID_A]);
  });

  it('replaces the index entry when a macro is saved again', async () => {
    const storage = new MacroStorage(dir);
    await storage.save(macro(ID_A, 'First name', '2026-02-01T00:00:00Z'));
    await storage.save(macro(ID_A, 'Second name', '2026-02-02T00:00:00Z'));

    const index = JSON.parse(await fs.readFile(path.join(dir, 'index.json'), 'utf8'));
    expect(index.macros).toHaveLength(1);
    expect(index.macros[0].name).toBe('Second name');
  });

  it('deletes a macro and its index entry', async () => {
    const storage = new MacroStorage(dir);
    await storage.save(macro(ID_A, 'A', '2026-02-01T00:00:00Z'));
    await storage.save(macro(ID_B, 'B', '2026-03-01T00:00:00Z'));
    await storage.delete(ID_A);

    expect(await storage.load(ID_A)).toBeNull();
    expect((await storage.list()).map(m => m.id)).toEqual([ID_B]);
  });

  it('searches by name, category and tags', async () => {
    const storage = new MacroStorage(dir);
    await storage.save(macro(ID_A, 'List aliases', '2026-02-01T00:00:00Z'));
    await storage.save(macro(ID_B, 'Add VLAN', '2026-03-01T00:00:00Z', { category: 'network', tags: ['vlan'] }));

    expect((await storage.search({ name: 'alias' })).map(m => m.id)).toEqual([ID_A]);
    expect((await storage.search({ category: 'network' })).map(m => m.id)).toEqual([ID_B]);
    expect((await storage.search({ tags: ['vlan'] })).map(m => m.id)).toEqual([ID_B]);
    expect(await storage.search({ tags: ['vlan', 'alias'] })).toEqual([]);
  });
});

describe('MacroStorage ids stay inside the storage directory', () => {
  // The storage dir is <tmp>/store; a JSON file next to it must survive.
  let store: string;
  let outside: string;
  beforeEach(async () => {
    store = path.join(dir, 'store');
    outside = path.join(dir, 'settings.json');
    await fs.mkdir(store);
    await fs.writeFile(outside, JSON.stringify({ secret: 'do-not-read' }));
  });

  const traversal = ['../settings', '../../settings', '/etc/passwd', 'a/../../settings', '..', '.hidden', 'index', ''];

  it.each(traversal)('delete(%j) does not remove a file outside the directory', async (id) => {
    await expect(new MacroStorage(store).delete(id)).rejects.toThrow(/Invalid macro id/);
    await expect(fs.readFile(outside, 'utf8')).resolves.toContain('do-not-read');
  });

  it.each(traversal)('load(%j) does not read a file outside the directory', async (id) => {
    expect(await new MacroStorage(store).load(id)).toBeNull();
  });

  it('save() refuses an id that would write outside the directory', async () => {
    await expect(new MacroStorage(store).save(macro('../settings', 'x', '2026-02-01T00:00:00Z')))
      .rejects.toThrow(/Invalid macro id/);
    await expect(fs.readFile(outside, 'utf8')).resolves.toContain('do-not-read');
  });

  it('still deletes a macro by its UUID', async () => {
    const storage = new MacroStorage(store);
    await storage.save(macro(ID_A, 'x', '2026-02-01T00:00:00Z'));
    await storage.delete(ID_A);
    expect(await storage.load(ID_A)).toBeNull();
  });
});
