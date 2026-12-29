// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Roles (#155): what each built-in role permits, role files, and the checks
// on API paths behind the ones on tools.
import { describe, it, expect } from '@jest/globals';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { FEATURES, MCP_RESOURCES, TOOLS } from '../../src/features/index.js';
import { defineFeature } from '../../src/features/define.js';
import { registerFeatures } from '../../src/features/registry.js';
import { Access, BUILT_IN_ROLES, loadAccess } from '../../src/roles.js';
import { fakeApiClient, featureHarness } from '../helpers/feature-harness.js';
import macro from '../../src/features/macro.js';
import iac from '../../src/features/iac.js';

const names = FEATURES.map(f => f.name);
const role = (OPNSENSE_ROLE: string, OPNSENSE_ROLES_FILE?: string) => loadAccess({ OPNSENSE_ROLE, OPNSENSE_ROLES_FILE }, names)!;
const toolsOf = (access: Access) => TOOLS.filter(t => access.permits(t.feature.name, t.level)).map(t => t.definition.name);
const levelOf = (name: string) => TOOLS.find(t => t.definition.name === name)!.level;

function roleFile(content: unknown): string {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'roles-')), 'roles.json');
  fs.writeFileSync(file, typeof content === 'string' ? content : JSON.stringify(content));
  return file;
}

describe('tool levels', () => {
  it('derives read and change, and keeps what a tool declares', () => {
    expect(levelOf('list_firewall_rules')).toBe('read');
    expect(levelOf('create_firewall_rule')).toBe('change');
    expect(levelOf('toggle_firewall_rule')).toBe('operate');
    expect(levelOf('ssh_execute')).toBe('admin');
  });

  const one = (tool: object) => () => registerFeatures([defineFeature({
    name: 'f', title: 'F', resources: () => ({}),
    tools: [{ name: 'x', description: 'x', inputSchema: { type: 'object', properties: {} }, handler: async () => ({ content: [] }), ...tool } as any],
  })]);

  it('refuses a tool whose level cannot be derived, and a write that says it reads', () => {
    expect(one({ writes: 'local' })).toThrow('must declare a level');
    expect(one({ writes: 'ssh' })).toThrow('must declare a level');
    expect(one({ writes: 'firewall', level: 'read' })).toThrow('cannot be read');
  });

  it('has every tool that can get around the other levels as admin', () => {
    expect(TOOLS.filter(t => t.level === 'admin').map(t => t.definition.name)).toEqual([
      'configure', 'update_firmware', 'create_backup', 'diff_backups', 'restore_backup', 'ssh_execute', 'ssh_backup_config', 'ssh_restore_config', 'ssh_batch_execute',
    ]);
  });

  it('has these as operate', () => {
    expect(TOOLS.filter(t => t.level === 'operate').map(t => t.definition.name)).toMatchSnapshot();
  });
});

describe('built-in roles', () => {
  it.each(Object.keys(BUILT_IN_ROLES))('%s permits these tools', name => {
    expect(toolsOf(role(name))).toMatchSnapshot();
  });

  it('viewer changes nothing, and admin has every tool', () => {
    expect(TOOLS.filter(t => role('viewer').permits(t.feature.name, t.level) && t.writes !== 'none')).toEqual([]);
    expect(toolsOf(role('admin'))).toHaveLength(TOOLS.length);
  });

  it('an area role reaches no other feature', () => {
    const features = new Set(TOOLS.filter(t => role('dns-admin').permits(t.feature.name, t.level)).map(t => t.feature.name));
    expect([...features]).toEqual(['dns']);
    expect([...MCP_RESOURCES.values()].filter(r => role('dns-admin').permits(r.feature.name, r.level ?? 'read')).map(r => r.uri)).toEqual(['opnsense://dns/blocklist']);
  });

  it('combined roles permit exactly the sum', () => {
    const sum = new Set([...toolsOf(role('viewer')), ...toolsOf(role('dns-admin'))]);
    expect(new Set(toolsOf(role(' viewer , dns-admin ')))).toEqual(sum);
  });
});

describe('OPNSENSE_ROLE', () => {
  it('restricts nothing when it is not set', () => {
    expect(loadAccess({}, names)).toBeNull();
  });

  it.each(['', ' , ', 'viwer', 'viewer,nope', 'toString', '__proto__'])('refuses to start with %j', value => {
    expect(() => role(value)).toThrow(/OPNSENSE_ROLE/);
  });

  it('takes roles from a file, together with built-in ones', () => {
    const file = roleFile({ 'dns-operator': { allow: ['dns:change', 'firewall-aliases:*'] } });
    const access = role('dns-operator', file);
    expect(access.permits('dns', 'change')).toBe(true);
    expect(access.permits('dns', 'read')).toBe(false);
    expect(access.permits('firewall-aliases', 'operate')).toBe(true);
    expect(access.permits('nat', 'read')).toBe(false);
    expect(role('viewer,dns-operator', file).permits('nat', 'read')).toBe(true);
  });

  it.each([
    ['not JSON', '{', /cannot read the role file .*JSON/],
    ['a list', [], /must hold one JSON object/],
    ['a built-in name', { viewer: { allow: ['*:*'] } }, /"viewer" is built in/],
    ['an unknown feature', { r: { allow: ['dsn:read'] } }, /"dsn:read" is not a permission/],
    ['an unknown level', { r: { allow: ['dns:write'] } }, /"dns:write" is not a permission/],
    ['no level', { r: { allow: ['dns'] } }, /"dns" is not a permission/],
    ['too many parts', { r: { allow: ['dns:read:x'] } }, /"dns:read:x" is not a permission/],
    ['nothing allowed', { r: { allow: [] } }, /role "r" must be/],
    ['a key it does not know', { r: { allow: ['dns:read'], deny: ['dns:change'] } }, /role "r" must be/],
    ['no definition', { r: null }, /role "r" must be/],
  ])('refuses a role file with %s', (_what, content, why) => {
    expect(() => role('viewer', roleFile(content))).toThrow(why);
  });

  it('refuses a role file that is missing', () => {
    expect(() => role('viewer', '/nonexistent/roles.json')).toThrow('cannot read the role file');
  });

  it('says what is missing and who can grant it', () => {
    const text = role('viewer').refusal("Tool 'block_domain'", 'dns', 'change');
    expect(text).toContain('dns:change');
    expect(text).toContain('the active role is viewer');
    expect(text).toContain('OPNSENSE_ROLE');
  });
});

describe('API paths', () => {
  it('a macro step needs the permission of the area and level it reaches', () => {
    const dns = role('dns-admin');
    expect(dns.requestRefusal('POST', '/unbound/settings/addDnsbl')).toBeNull();
    expect(dns.requestRefusal('POST', '/api/unbound/service/reconfigure')).toBeNull();
    expect(dns.requestRefusal('POST', '/firewall/filter/addRule')).toContain('firewall-rules:change');
    expect(dns.requestRefusal('GET', '/firewall/filter/get')).toContain('firewall-rules:read');
    const operator = role('operator');
    expect(operator.requestRefusal('POST', '/firewall/filter/toggle_rule/x/1')).toBeNull();
    expect(operator.requestRefusal('POST', '/firewall/filter/setRule/x')).toContain('firewall-rules:change');
    // A search is a GET (#238). A POST search, as macros recorded before 1.4.2 hold it,
    // is replayed as that GET, so it is a read too (#244); other POSTs are not.
    expect(operator.requestRefusal('GET', '/firewall/filter/searchRule')).toBeNull();
    expect(operator.requestRefusal('POST', '/firewall/filter/searchRule')).toBeNull();
    expect(operator.requestRefusal('POST', '/firewall/filter/addRule')).toContain('firewall-rules:change');
    expect(role('viewer').requestRefusal('POST', '/diagnostics/firewall/query_states')).toBeNull();
  });

  it.each(['/core/backup/download/this', '/api/core/backup/download/this', '//core//backup/download/this', '/CORE/Backup/download/this?x=1',
    '/%63ore/backup/download/this', '/core/system/reboot', '/auth/user/add', '/core/firmware/update'])('only admin reaches %s', p => {
    const write = !p.includes('backup');
    expect(role('viewer,operator,firewall-admin,dns-admin').requestRefusal(write ? 'POST' : 'GET', p)).toMatch(/is not permitted: it needs .*(:admin|system:change)/);
    expect(role('admin').requestRefusal(write ? 'POST' : 'GET', p)).toBeNull();
  });

  it('the API client refuses a change outside the role, and sends nothing', async () => {
    const { client, requests } = fakeApiClient({ api: { 'POST /unbound/service/reconfigure': { status: 'ok' }, 'GET /firewall/filter/searchRule': { rows: [] } } });
    const dns = role('dns-admin');
    client.setWriteCheck((m, p) => dns.writeRefusal(m, p));
    await expect(client.post('/firewall/filter/addRule', {})).rejects.toThrow('firewall-rules:change');
    await expect(client.post('/auth/user/add', {})).rejects.toThrow('*:admin');
    expect(requests).toEqual([]);
    await expect(client.post('/unbound/service/reconfigure')).resolves.toEqual({ status: 'ok' });
    await expect(client.search('/firewall/filter/searchRule')).resolves.toEqual({ rows: [] });
  });

  it('viewer sends no change at all', () => {
    for (const [p, needs] of [['/unbound/settings/addDnsbl', 'dns:change'], ['/firewall/filter/apply', 'firewall-rules:change'], ['/core/firmware/update', 'firmware:change'], ['/x/y/z', '*:admin']]) {
      expect(role('viewer').writeRefusal('POST', p)).toContain(`it needs ${needs}`);
    }
  });
});

/**
 * Every POST in the source that changes something is one the client's check
 * places in an area, so it never refuses a tool its role permits.
 */
it('knows the area of every controller the source posts to', () => {
  const files = fs.readdirSync('src', { recursive: true, encoding: 'utf8' }).filter(f => f.endsWith('.ts') && !f.startsWith('macro'));
  const everyArea = new Access('all areas', names.map(n => `${n}:*`));
  const unknown = files.flatMap(f => [...fs.readFileSync(path.join('src', f), 'utf8').matchAll(/\.post(?:<\w+>)?\(\s*['"`](\/[\w/]+)/g)]
    .map(m => m[1]).filter(p => p.split('/').length > 3 && everyArea.writeRefusal('POST', p) !== null).map(p => `${f}: ${p}`));
  expect(unknown).toEqual([]);
});

describe('tools that reach other features', () => {
  const recorder = (steps: Array<{ method: string; path: string }>) => {
    const played: boolean[] = [];
    return { played, playMacro: async (_id: string, o: { dryRun?: boolean }) => { played.push(o.dryRun !== true); return steps.map(call => ({ call, dryRun: o.dryRun })); } };
  };

  const play = async (access: Access | null, steps: Array<{ method: string; path: string }>) => {
    const fake = recorder(steps);
    const tool = registerFeatures([macro]).find(t => t.definition.name === 'macro_play')!;
    const ctx: any = { access, ensureInitialized: async () => {}, resourcesOf: () => ({ recorder: fake }) };
    const text = await tool.handler(ctx, { id: 'm' }).then(r => (r.content[0] as any).text, e => e.message);
    return { text, sent: fake.played.includes(true) };
  };
  const steps = [{ method: 'GET', path: '/unbound/settings/get' }, { method: 'POST', path: '/firewall/filter/addRule' }];

  it('macro_play sends nothing when one step is outside the role', async () => {
    const { text, sent } = await play(role('dns-admin'), steps);
    expect(text).toContain('step 2: POST /firewall/filter/addRule');
    expect(text).not.toContain('step 1');
    expect(sent).toBe(false);
  });

  it('macro_play runs when every step is permitted, or no role is set', async () => {
    expect((await play(role('admin'), steps)).sent).toBe(true);
    expect((await play(null, steps)).sent).toBe(true);
  });

  it('a deployment needs the permission on each kind of resource', async () => {
    const access = new Access('iac-only', ['iac:operate', 'vlans:read']);
    const h = featureHarness(iac, { access });
    const rule = { type: 'opnsense:firewall:rule', id: 'r', name: 'r', properties: {} };
    expect(await h.text('iac_plan_deployment', { name: 'role-test', resources: [rule] })).toContain('firewall-rules:read');
  });
});
