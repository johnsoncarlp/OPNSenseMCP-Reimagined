// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import { FirewallAliasResource } from '../../../src/resources/firewall/alias.js';

const UUID = '206e0795-3fb2-40fa-baf8-ee6e4716ab8e';
const opt = (keys: string[], all: string[] = keys) =>
  Object.fromEntries(all.map(k => [k, { value: k, selected: keys.includes(k) ? 1 : 0 }]));

function fakeClient() {
  const item = {
    enabled: '1', name: 'cams', type: opt(['host'], ['host', 'network']),
    content: opt(['192.0.2.1', '192.0.2.2'], ['192.0.2.1', '192.0.2.2', 'other_alias']),
    description: 'cameras', current_items: '2', password: 'secret',
  };
  return {
    get: jest.fn(async (p: string) => {
      if (p === '/firewall/alias/getAliasUUID/cams') return { uuid: UUID };
      if (p === '/firewall/alias/getAliasUUID/nope') return [];
      if (p === `/firewall/alias/getItem/${UUID}`) return { alias: item };
      throw new Error('unexpected GET ' + p);
    }),
    get search() { return this.post; },
    post: jest.fn(async (p: string) => {
      if (p === '/firewall/alias/searchItem') return { rows: [{ uuid: UUID, name: 'cams', type: 'host', enabled: '1', content: '192.0.2.1\n192.0.2.2', description: 'cameras', current_items: '2' }] };
      if (p === '/firewall/alias/addItem') return { result: 'saved', uuid: 'new-uuid' };
      if (p.startsWith('/firewall/alias/setItem/')) return { result: 'saved' };
      if (p.startsWith('/firewall/alias/delItem/')) return { result: 'deleted' };
      if (p === '/firewall/alias/reconfigure') return { status: 'ok' };
      throw new Error('unexpected POST ' + p);
    }),
  };
}
const posted = (c: ReturnType<typeof fakeClient>, prefix: string) =>
  c.post.mock.calls.filter(([p]) => p.startsWith(prefix));

describe('FirewallAliasResource', () => {
  it('lists aliases with content split into entries', async () => {
    const [a] = await new FirewallAliasResource(fakeClient() as any).list('cams');
    expect(a).toMatchObject({ name: 'cams', type: 'host', enabled: true, content: ['192.0.2.1', '192.0.2.2'], currentItems: 2 });
  });

  it('gets by name, keeping only selected option keys', async () => {
    const a = await new FirewallAliasResource(fakeClient() as any).get('cams');
    expect(a).toMatchObject({ uuid: UUID, type: 'host', content: ['192.0.2.1', '192.0.2.2'] });
    expect(a).not.toHaveProperty('password');
  });

  it('returns null for an unknown uuid, for which OPNsense sends the empty form (#266)', async () => {
    const c = { ...fakeClient(), get: async () => ({ alias: { name: '', type: {}, content: {} } }) };
    expect(await new FirewallAliasResource(c as any).get('0b6c1a52-1f0e-4c38-9a1d-6f1e2d3c4b5a')).toBeNull();
  });

  it('returns null for an unknown name', async () => {
    expect(await new FirewallAliasResource(fakeClient() as any).get('nope')).toBeNull();
  });

  it('creates with newline-joined content, then applies', async () => {
    const c = fakeClient();
    await new FirewallAliasResource(c as any).create({ name: 'n', type: 'host', content: ['192.0.2.9', ' 192.0.2.10 ', ''] });
    expect(posted(c, '/firewall/alias/addItem')[0][1].alias).toMatchObject({ enabled: '1', content: '192.0.2.9\n192.0.2.10' });
    expect(posted(c, '/firewall/alias/reconfigure')).toHaveLength(1);
  });

  it('updates only the changed fields (never round-trips credentials)', async () => {
    const c = fakeClient();
    await new FirewallAliasResource(c as any).update('cams', { removeEntries: ['192.0.2.2'], addEntries: ['192.0.2.3', '192.0.2.1'] });
    const [[path, body]] = posted(c, '/firewall/alias/setItem/');
    expect(path).toBe(`/firewall/alias/setItem/${UUID}`);
    expect(body).toEqual({ alias: { content: '192.0.2.1\n192.0.2.3' } });
    expect(posted(c, '/firewall/alias/reconfigure')).toHaveLength(1);
  });

  it('skips the write entirely when nothing changes', async () => {
    const c = fakeClient();
    await new FirewallAliasResource(c as any).update('cams', {});
    expect(posted(c, '/firewall/alias/setItem/')).toHaveLength(0);
  });

  it('deletes by name and applies', async () => {
    const c = fakeClient();
    await new FirewallAliasResource(c as any).delete('cams');
    expect(posted(c, `/firewall/alias/delItem/${UUID}`)).toHaveLength(1);
    expect(posted(c, '/firewall/alias/reconfigure')).toHaveLength(1);
  });

  it('surfaces validation errors from addItem', async () => {
    const c = fakeClient();
    c.post.mockResolvedValueOnce({ result: 'failed', validations: { 'alias.name': 'exists' } });
    await expect(new FirewallAliasResource(c as any).create({ name: 'cams', type: 'host', content: [] }))
      .rejects.toThrow(/alias.name/);
  });
});

describe('dry-run', () => {
  it('reports the would-be alias, flagged, instead of the unchanged one', async () => {
    const c = fakeClient();
    const real = c.post.getMockImplementation()!;
    c.post.mockImplementation(async (p: string, ...rest: any[]) =>
      p.startsWith('/firewall/alias/setItem/') || p === '/firewall/alias/reconfigure'
        ? { result: 'dry-run', dryRun: true }
        : real(p, ...rest)
    );
    const a = await new FirewallAliasResource(c as any).update('cams', { removeEntries: ['192.0.2.2'] });
    expect(a).toMatchObject({ dryRun: true, content: ['192.0.2.1'] });
  });
});

describe('editContent', () => {
  it('replaces, then adds missing, then removes', () => {
    expect(FirewallAliasResource.editContent(['a', 'b'], { content: ['x'], addEntries: ['y', 'x'], removeEntries: ['y'] }))
      .toEqual(['x']);
  });
});
