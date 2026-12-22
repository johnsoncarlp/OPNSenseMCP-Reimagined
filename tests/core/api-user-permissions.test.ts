// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// scripts/create-api-user.mjs: the privileges per feature, and creating a user with them (#171).
import { describe, it, expect } from '@jest/globals';
import { spawnSync } from 'child_process';
import { FEATURES as MCP_FEATURES } from '../../src/features/index.js';
import { Access, BUILT_IN_ROLES } from '../../src/roles.js';
import {
  BASE, CONFIG_HISTORY, FEATURES, NO_PRIVILEGES, PRIVILEGES, READ_ONLY, ROLES, apiClient, createApiUser, privilegesFor, privilegesForRoles, updateApiUser,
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

const cli = (...args: string[]) => spawnSync(process.execPath, ['scripts/create-api-user.mjs', '--name', 'mcp', '--dry-run', ...args], { encoding: 'utf8', env: { PATH: process.env.PATH } });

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

  it('works from the command line, and does not mix with --features or --read-only', () => {
    const r = cli('--role', 'firewall-admin');
    expect(r.status).toBe(0);
    expect(r.stderr).toMatch(/Left out: Diagnostics: Configuration History/);
    for (const args of [['--role', ''], ['--role', 'viewer', '--features', 'dns'], ['--role', 'viewer', '--read-only']]) {
      expect(cli(...args).status).toBe(1);
    }
  });
});

describe('a read-only user (GHSA-96g5-fph4-vmmr, #238)', () => {
  // Read secrets, update the firewall, or save configuration on some release.
  const risky = ['page-diagnostics-tables', 'page-wireguard-config', 'page-system-certmanager', 'page-services-acmeclient', CONFIG_HISTORY,
    'page-filter-api', 'page-filter-snat-api', 'page-firewall-nat-1-1-edit', 'page-firewall-nat-npt', 'page-system-firmware-manualupdate',
    'page-snapshots', 'page-services-monit', 'page-dhcp-kea-v4', 'page-services-unbound', 'page-services-haproxy',
    'page-diagnostics-packetcapture', 'page-firewall-aliases'];
  // Only operate things despite "Deny config write": kept, on every release (#238).
  const operates = ['page-status-services', 'page-status-openvpn', 'page-status-ipsec', 'page-diagnostics-showstates', 'page-status-dhcpleases',
    'page-status-dnsoverview', 'page-services-dnsforwarder', 'page-hostdiscovery', 'page-wireguard-diagnostics', 'page-status-interfaces',
    'page-interfaces-vlan-edit', 'page-interfaces-groups-edit', 'page-system-gateways', 'page-system-gatewaygroups', 'page-diagnostics-health',
    'page-diagnostics-ping', 'page-diagnostics-traceroute', 'page-diagnostics-testport', 'page-diagnostics-logs-system', 'page-wireguard-logs',
    'page-system-status', 'page-interfaces-assignnetworkports'];

  it('gets nothing that reads secrets, updates the firewall or may save configuration, as viewer and with --read-only', () => {
    for (const ids of [privilegesForRoles(['viewer']).privileges, privilegesFor(Object.keys(FEATURES), { readOnly: true })]) {
      for (const id of risky) expect(ids).not.toContain(id);
      expect(ids).toContain(READ_ONLY);
      expect(ids).toEqual(expect.arrayContaining(['page-firewall-categories', 'page-diagnostics-arptable', 'page-diagnostics-routingtables']));
    }
  });

  it('keeps what only operates things, on every release and an unknown one', () => {
    for (const v of [undefined, '25.1.12', '25.7.11_9', '26.1.4', '26.7.11p3', 'OPNsense 26.4.2-amd64']) {
      const ids = privilegesForRoles(['viewer'], { version: v }).privileges;
      for (const id of operates) expect(`${v} ${id} ${ids.includes(id)}`).toBe(`${v} ${id} true`);
    }
  });

  it('keeps Kea only before 26.1.5, which shows the DDNS secret', () => {
    const on = (v?: string) => privilegesForRoles(['viewer'], { version: v }).privileges;
    expect(on('26.1.4')).toContain('page-dhcp-kea-v4');
    expect(on('25.7.11_9')).toContain('page-dhcp-kea-v4');
    for (const v of ['26.1.5', '26.7.11p3', undefined]) expect(on(v)).not.toContain('page-dhcp-kea-v4');
  });

  it('keeps Unbound from 26.7.1 on, where saving the blocklist is checked', () => {
    const on = (v?: string) => privilegesForRoles(['viewer'], { version: v }).privileges;
    expect(on('26.7.1')).toContain('page-services-unbound');
    expect(on('26.7')).not.toContain('page-services-unbound');
  });

  it('treats a Business Edition version as unknown, since it is built on an earlier community release', () => {
    const be = privilegesForRoles(['viewer'], { version: 'OPNsense 26.4.2-amd64' }).privileges;
    expect(be).toEqual(privilegesForRoles(['viewer']).privileges);
    expect(be).not.toContain('page-filter-api');
  });

  it('keeps rules and NAT from 26.1.11 on, where rolling back is checked; on 26.7 apply only operates', () => {
    const on = (v?: string) => privilegesForRoles(['viewer'], { version: v }).privileges;
    for (const id of ['page-filter-api', 'page-filter-snat-api', 'page-firewall-nat-1-1-edit', 'page-firewall-nat-npt', 'page-firewall-nat-portforward-edit']) {
      expect(on('OPNsense 26.1.11-amd64')).toContain(id);
      expect(on('OPNsense 26.7.11p3-amd64')).toContain(id);
      expect(on('OPNsense 26.7-amd64')).toContain(id);
      expect(on('OPNsense 26.1.10-amd64')).not.toContain(id);
      expect(on('OPNsense 25.7.11_9-amd64')).not.toContain(id);
    }
    for (const v of [undefined, 'OPNsense 26.7.11p3-amd64']) {
      for (const id of ['page-system-firmware-manualupdate', 'page-snapshots', 'page-services-monit', 'page-services-haproxy']) expect(on(v)).not.toContain(id);
    }
  });

  it('keeps PF tables from 26.7.1 on, where OPNsense checks Deny config write', () => {
    expect(privilegesForRoles(['viewer'], { version: 'OPNsense 26.7.11p3-amd64' }).privileges).toContain('page-diagnostics-tables');
    expect(privilegesForRoles(['viewer'], { version: 'OPNsense 26.7.1-amd64' }).privileges).toContain('page-diagnostics-tables');
    expect(privilegesForRoles(['viewer'], { version: 'OPNsense 26.7-amd64' }).privileges).not.toContain('page-diagnostics-tables');
    expect(privilegesForRoles(['viewer'], { version: 'OPNsense 26.1.11-amd64' }).privileges).not.toContain('page-diagnostics-tables');
    expect(privilegesFor(['firewall-aliases'], { readOnly: true, version: '25.7.11' })).not.toContain('page-diagnostics-tables');
  });

  it('gets Configuration History only with --config-history, which also works with --features', () => {
    expect(privilegesFor(['nat', 'backups'], { readOnly: true })).not.toContain(CONFIG_HISTORY);
    expect(privilegesFor(['nat'], { readOnly: true, configHistory: true })).toContain(CONFIG_HISTORY);
    expect(privilegesFor(['nat'])).not.toContain(CONFIG_HISTORY);
    expect(privilegesFor(['backups'])).toContain(CONFIG_HISTORY);
    const r = cli('--features', 'nat', '--read-only', '--config-history');
    expect(r.status).toBe(0);
    expect(r.stderr).toMatch(/Configuration History \(page-diagnostics-configurationhistory\)/);
    expect(r.stderr).not.toMatch(/Left out: Diagnostics: Configuration History/);
  });

  it('a user that changes things keeps them', () => {
    expect(privilegesForRoles(['operator']).privileges).toEqual(expect.arrayContaining(['page-diagnostics-tables', 'page-wireguard-config', 'page-system-certmanager']));
  });

  it('says in a dry run what it left out and why, and what a kept privilege still allows', () => {
    const r = cli('--role', 'viewer');
    expect(r.stderr).toMatch(/Left out for a read-only user: VPN: WireGuard: Configuration.*private keys/);
    expect(r.stderr).toMatch(/Left out for a read-only user: Diagnostics: PF Table IP addresses.*kept from 26.7.1 on/);
    expect(r.stderr).toMatch(/Left out for a read-only user: Services: DHCP: Kea\(v4\).*kept before 26.1.5/);
    expect(r.stderr).toMatch(/Careful: "Status: Services" also allows starting, stopping/);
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
  const privileges = privilegesFor(['firewall-rules', 'routing'], { readOnly: true });

  it('puts the privileges on a group with the user in it, not on the user', async () => {
    const f = fakeAuth();
    const made = await createApiUser(f.api, { name: 'mcp', privileges });
    expect(made).toMatchObject({ key: 'the-key', secret: 'the-secret', missing: [] });
    const body = (path: string) => f.calls.find(c => c.path === path)!.body;
    expect(body('auth/user/add').user).not.toHaveProperty('priv');
    expect(body('auth/group/add').group).toMatchObject({ name: 'mcp', member: '2001', priv: privileges.join(',') });
  });

  it('leaves out and reports privileges the firewall does not have', async () => {
    const f = fakeAuth({ offered: privileges.filter(p => p !== 'page-firewall-categories') });
    expect((await createApiUser(f.api, { name: 'mcp', privileges })).missing).toEqual(['page-firewall-categories']);
  });

  it('creates nothing if the user would not be read-only', async () => {
    const f = fakeAuth({ offered: privileges.filter(p => p !== READ_ONLY) });
    await expect(createApiUser(f.api, { name: 'mcp', privileges })).rejects.toThrow(/nothing was created/);
    expect(f.paths()).toEqual(['auth/group/get']);
  });

  it('undoes everything when the new uid is also in another group, such as admins', async () => {
    const f = fakeAuth({ answers: {
      'auth/group/search': { rows: [{ name: 'admins', uuid: 'g-admins' }] },
      'auth/group/get/g-admins': { group: { member: { 0: { selected: 1 }, 2001: { selected: 1 } } } },
    } });
    await expect(createApiUser(f.api, { name: 'mcp', privileges })).rejects.toThrow(/uid 2001, which is also a member of "admins"/);
    expect(f.paths().filter(p => p.includes('/del/'))).toEqual(['auth/group/del/group-1', 'auth/user/del/user-1']);
    expect(f.paths().some(p => p.includes('add_api_key'))).toBe(false);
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

/** Stand-in for a user and group that createApiUser made earlier. */
function fakeExisting({ has = [] as string[], members = ['2000'], offered = Object.keys(PRIVILEGES), own = [] as string[], answers = {} as Record<string, unknown> } = {}) {
  const calls: Array<{ path: string; body: any }> = [];
  let priv = [...has];
  const api = async (method: string, path: string, body?: any): Promise<any> => {
    calls.push({ path, body });
    if (path in answers) return answers[path];
    if (path === 'auth/user/search') return { rows: [{ name: 'mcp', uid: '2000', uuid: 'user-1' }, { name: 'mcp2', uid: '2001', uuid: 'user-2' }] };
    if (path === 'auth/group/search') return { rows: [{ name: 'mcp', uuid: 'group-1' }] };
    if (path === 'auth/group/get/group-1') {
      return { group: {
        priv: Object.fromEntries(offered.map(id => [id, { selected: priv.includes(id) ? 1 : 0 }])),
        member: { 0: { value: 'root', selected: 0 }, 2000: { value: 'mcp', selected: members.includes('2000') ? 1 : 0 }, 2001: { value: 'mcp2', selected: members.includes('2001') ? 1 : 0 } },
      } };
    }
    if (path === 'auth/group/set/group-1') { priv = body.group.priv.split(','); return { result: 'saved' }; }
    if (path === 'auth/user/get/user-1') return { user: { priv: Object.fromEntries(Object.keys(PRIVILEGES).map(id => [id, { selected: own.includes(id) ? 1 : 0 }])) } };
    if (path.startsWith('auth/user/add_api_key/')) return { result: 'ok', key: 'new-key', secret: 'new-secret' };
    throw new Error('unexpected ' + path);
  };
  return { api, calls, paths: () => calls.map(c => c.path), priv: () => priv };
}

describe('updateApiUser (#231)', () => {
  it('refuses a user with privileges of its own, which would add to the group and can void Deny config write', async () => {
    const f = fakeExisting({ has: ['user-config-readonly'], own: ['page-status-services'] });
    await expect(updateApiUser(f.api, { name: 'mcp', privileges: ['user-config-readonly'] })).rejects.toThrow(/privileges of its own \(page-status-services\).*Nothing was changed/);
    expect(f.paths().filter(p => p.includes('/set/'))).toEqual([]);
  });

  const now = privilegesFor(['dns', 'firewall-rules'], { readOnly: true, version: '26.1.11' });
  const before = [...privilegesFor(['dns'], { readOnly: true }), 'page-diagnostics-configurationhistory'];

  it('sets the group to what the features need now, reports the difference, and keeps the user and keys', async () => {
    const f = fakeExisting({ has: before });
    const u = await updateApiUser(f.api, { name: 'mcp', privileges: now });
    expect(u.added.sort()).toEqual(['page-filter-api', 'page-firewall-categories', 'page-firewall-rules'].sort());
    expect(u.removed).toEqual(['page-diagnostics-configurationhistory']);
    expect(u.changed).toBe(true);
    expect(f.priv().sort()).toEqual([...now].sort());
    expect(f.calls.find(c => c.path === 'auth/group/set/group-1')!.body.group).toEqual({ name: 'mcp', priv: now.join(',') });
    expect(f.paths().some(p => /user\/(add|set|del)|add_api_key|group\/del/.test(p))).toBe(false);
    expect(u).not.toHaveProperty('key');
  });

  it('only reads in a dry run', async () => {
    const f = fakeExisting({ has: before });
    const u = await updateApiUser(f.api, { name: 'mcp', privileges: now, dryRun: true });
    expect(u.added.length).toBe(3);
    expect(f.paths().filter(p => p.includes('/set/'))).toEqual([]);
  });

  it('changes nothing when the group is current', async () => {
    const f = fakeExisting({ has: now });
    expect(await updateApiUser(f.api, { name: 'mcp', privileges: now })).toMatchObject({ added: [], removed: [], changed: false });
    expect(f.paths().filter(p => p.includes('/set/'))).toEqual([]);
  });

  it('adds a key only when asked', async () => {
    const f = fakeExisting({ has: now });
    expect(await updateApiUser(f.api, { name: 'mcp', privileges: now, newKey: true })).toMatchObject({ key: 'new-key', secret: 'new-secret' });
  });

  it('leaves out what the firewall does not offer', async () => {
    const f = fakeExisting({ has: before, offered: Object.keys(PRIVILEGES).filter(p => p !== 'page-firewall-rules') });
    const u = await updateApiUser(f.api, { name: 'mcp', privileges: now });
    expect(u.missing).toEqual(['page-firewall-rules']);
    expect(f.priv()).not.toContain('page-firewall-rules');
  });

  it.each([
    ['the user is not in the group', { members: [] }, /not a member/],
    ['others are in the group too', { members: ['2000', '2001'] }, /other members \(uid 2001\)/],
    ['Deny config write is not offered', { offered: Object.keys(PRIVILEGES).filter(p => p !== READ_ONLY) }, /Deny config write/],
  ])('changes nothing when %s', async (_name, opts, message) => {
    const f = fakeExisting({ has: before, ...opts });
    await expect(updateApiUser(f.api, { name: 'mcp', privileges: now })).rejects.toThrow(message);
    expect(f.paths().filter(p => p.includes('/set/') || p.includes('add_api_key'))).toEqual([]);
  });

  it('changes nothing when the user is also in another group', async () => {
    const f = fakeExisting({ has: before, answers: {
      'auth/group/search': { rows: [{ name: 'mcp', uuid: 'group-1' }, { name: 'admins', uuid: 'g-admins' }] },
      'auth/group/get/g-admins': { group: { member: { 0: { selected: 1 }, 2000: { selected: 1 } } } },
    } });
    await expect(updateApiUser(f.api, { name: 'mcp', privileges: now })).rejects.toThrow(/also a member of "admins"/);
    expect(f.paths().filter(p => p.includes('/set/'))).toEqual([]);
  });

  it('refuses a name with no user or group', async () => {
    const f = fakeExisting();
    await expect(updateApiUser(f.api, { name: 'other', privileges: now })).rejects.toThrow(/no user named "other".*without --update/);
  });

  it('does not trust "saved" when the privileges did not change', async () => {
    const f = fakeExisting({ has: before, answers: { 'auth/group/set/group-1': { result: 'saved' } } });
    await expect(updateApiUser(f.api, { name: 'mcp', privileges: now })).rejects.toThrow(/not the ones sent/);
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

  it('takes --new-key only with --update', () => {
    const r = run('--new-key');
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/--new-key goes with --update/);
  });

  it('shows a read-only user as such, and contacts nothing in a dry run', () => {
    const r = run('--read-only', '--dry-run');
    expect(r.status).toBe(0);
    expect(r.stderr).toMatch(/Privileges for mcp \(read-only\)/);
    expect(r.stderr).toMatch(/Deny config write/);
    expect(r.stderr).not.toMatch(/Alias: Edit/);
  });
});
