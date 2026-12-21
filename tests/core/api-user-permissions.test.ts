// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// scripts/create-api-user.mjs: the privileges per feature, and creating a user with them (#171).
import { describe, it, expect } from '@jest/globals';
import { spawnSync } from 'child_process';
import { FEATURES as MCP_FEATURES } from '../../src/features/index.js';
import { Access, BUILT_IN_ROLES } from '../../src/roles.js';
import {
  BASE, CONFIG_HISTORY, FEATURES, NO_PRIVILEGES, PRIVILEGES, READ_ONLY, ROLES, apiClient, createApiUser, privilegesFor, privilegesForRoles,
} from '../../scripts/create-api-user.mjs';

describe('the privilege map', () => {
  it('covers exactly the features of the server', () => {
    expect([...Object.keys(FEATURES), ...Object.keys(NO_PRIVILEGES)].sort()).toEqual(MCP_FEATURES.map(f => f.name).sort());
  });

  it('names every privilege it uses, and uses every one it names', () => {
    const used = new Set([...BASE, READ_ONLY, ...Object.values(FEATURES).flatMap(f => [...f.read, ...f.write])]);
    expect([...used].sort()).toEqual(Object.keys(PRIVILEGES).sort());
  });

  it('never grants all pages', () => {
    expect(Object.keys(PRIVILEGES)).not.toContain('page-all');
  });
});

describe('privilegesFor', () => {
  it('leaves out write privileges and denies config writes for a read-only user', () => {
    expect(privilegesFor(['firewall-aliases'])).toContain('page-firewall-alias-edit');
    const ro = privilegesFor(['firewall-aliases'], { readOnly: true });
    expect(ro).not.toContain('page-firewall-alias-edit');
    expect(ro).toContain(READ_ONLY);
  });

  it('refuses an unknown feature', () => {
    expect(() => privilegesFor(['dns', 'toString'])).toThrow(/Unknown feature "toString"/);
  });
});

describe('a user for a role', () => {
  it('has the same roles as the server, over the same features', () => {
    expect(Object.keys(ROLES)).toEqual(Object.keys(BUILT_IN_ROLES));
    for (const [name, r] of Object.entries(ROLES)) {
      const access = new Access(name, BUILT_IN_ROLES[name]);
      expect(r.features).toEqual(Object.keys(FEATURES).filter(f => access.permits(f, 'read')));
      expect(r.write ?? false).toBe(r.features.every(f => access.permits(f, 'change')));
      expect(r.readOnly ?? false).toBe(!r.features.some(f => access.permits(f, 'operate')));
    }
  });

  it('gives an area role only its area, and Configuration History only on request', () => {
    expect(privilegesForRoles(['dns-admin']).privileges).toEqual(privilegesFor(['dns']));
    for (const name of Object.keys(ROLES)) expect(privilegesForRoles([name]).privileges.includes(CONFIG_HISTORY)).toBe(name === 'admin');
    expect(privilegesForRoles(['firewall-admin'], { configHistory: true }).privileges).toContain(CONFIG_HISTORY);
  });

  it('denies config writes only when every role reads', () => {
    expect(privilegesForRoles(['viewer'])).toMatchObject({ readOnly: true, privileges: expect.arrayContaining([READ_ONLY]) });
    const both = privilegesForRoles(['viewer', 'firewall-admin']);
    expect(both.readOnly).toBe(false);
    expect(both.privileges).not.toContain(READ_ONLY);
    expect(both.privileges).toContain('page-firewall-alias-edit');
  });

  it('refuses an unknown role', () => {
    expect(() => privilegesForRoles(['constructor'])).toThrow(/Unknown role/);
  });

  const cli = (...args: string[]) => spawnSync(process.execPath, ['scripts/create-api-user.mjs', '--name', 'mcp', '--dry-run', ...args], { encoding: 'utf8', env: { PATH: process.env.PATH } });
  it('works from the command line, and does not mix with --features or --read-only', () => {
    const r = cli('--role', 'firewall-admin');
    expect(r.status).toBe(0);
    expect(r.stderr).toMatch(/Left out: Diagnostics: Configuration History/);
    for (const args of [['--role', ''], ['--role', 'viewer', '--features', 'dns'], ['--role', 'viewer', '--read-only'], ['--features', 'dns', '--config-history']]) {
      expect(cli(...args).status).toBe(1);
    }
  });
});

/** Stand-in for OPNsense's auth API. `answers` replaces single answers. */
function fakeAuth({ offered = Object.keys(PRIVILEGES), answers = {} as Record<string, unknown>, existing = [] as string[] } = {}) {
  const calls: Array<{ path: string; body: any }> = [];
  const users = existing.map(name => ({ name, uid: '2000' }));
  const api = async (method: string, path: string, body?: any): Promise<any> => {
    calls.push({ path, body });
    if (path in answers) return answers[path];
    if (path === 'auth/group/get') return { group: { priv: Object.fromEntries(offered.map(id => [id, { selected: 0 }])) } };
    if (path === 'auth/user/search') return { rows: [...users] };
    if (path === 'auth/group/search') return { rows: [] };
    if (path === 'auth/user/add') { users.push({ name: body.user.name, uid: '2001' }); return { result: 'saved', uuid: 'user-1' }; }
    if (path === 'auth/group/add') return { result: 'saved', uuid: 'group-1' };
    if (path.startsWith('auth/user/add_api_key/')) return { result: 'ok', key: 'the-key', secret: 'the-secret' };
    return { result: 'deleted' };
  };
  return { api, calls, paths: () => calls.map(c => c.path) };
}

describe('createApiUser', () => {
  const privileges = privilegesFor(['dns'], { readOnly: true });

  it('puts the privileges on a group with the user in it, not on the user', async () => {
    const f = fakeAuth();
    const made = await createApiUser(f.api, { name: 'mcp', privileges });
    expect(made).toMatchObject({ key: 'the-key', secret: 'the-secret', missing: [] });
    const body = (path: string) => f.calls.find(c => c.path === path)!.body;
    expect(body('auth/user/add').user).not.toHaveProperty('priv');
    expect(body('auth/group/add').group).toMatchObject({ name: 'mcp', member: '2001', priv: privileges.join(',') });
  });

  it('leaves out and reports privileges the firewall does not have', async () => {
    const f = fakeAuth({ offered: privileges.filter(p => p !== 'page-services-unbound') });
    expect((await createApiUser(f.api, { name: 'mcp', privileges })).missing).toEqual(['page-services-unbound']);
  });

  it('creates nothing if the user would not be read-only', async () => {
    const f = fakeAuth({ offered: privileges.filter(p => p !== READ_ONLY) });
    await expect(createApiUser(f.api, { name: 'mcp', privileges })).rejects.toThrow(/nothing was created/);
    expect(f.paths()).toEqual(['auth/group/get']);
  });

  it('does not touch an existing user', async () => {
    const f = fakeAuth({ existing: ['mcp'] });
    await expect(createApiUser(f.api, { name: 'mcp', privileges })).rejects.toThrow(/already exists/);
    expect(f.paths().some(p => /add|del/.test(p))).toBe(false);
  });

  it.each([
    ['the group is refused', { 'auth/group/add': { result: 'failed', validations: { 'group.name': 'bad' } } }, ['auth/user/del/user-1']],
    ['no key comes back', { 'auth/user/add_api_key/mcp': { result: 'failed' } }, ['auth/group/del/group-1', 'auth/user/del/user-1']],
  ])('removes what it made when %s', async (_name, answers, removed) => {
    const f = fakeAuth({ answers });
    await expect(createApiUser(f.api, { name: 'mcp', privileges })).rejects.toThrow();
    expect(f.paths().filter(p => p.includes('/del/'))).toEqual(removed);
  });
});

describe('apiClient', () => {
  it('does not send an administrator key over http', () => {
    expect(() => apiClient({ host: 'http://192.0.2.1', key: 'k', secret: 's' })).toThrow(/https/);
  });
});

describe('the command line', () => {
  const run = (...args: string[]) => spawnSync(process.execPath, ['scripts/create-api-user.mjs', '--name', 'mcp', '--features', 'firewall-aliases', ...args],
    { encoding: 'utf8', env: { PATH: process.env.PATH } });

  it.each(['--readonly', '--read-only=true', '--dryrun', 'read-only'])('stops at %s instead of ignoring it', option => {
    const r = run(option);
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/^Error: /);
    expect(r.stderr).not.toMatch(/Privileges for/);
  });

  it('shows a read-only user as such, and contacts nothing in a dry run', () => {
    const r = run('--read-only', '--dry-run');
    expect(r.status).toBe(0);
    expect(r.stderr).toMatch(/Privileges for mcp \(read-only\)/);
    expect(r.stderr).toMatch(/Deny config write/);
    expect(r.stderr).not.toMatch(/Alias: Edit/);
  });
});
