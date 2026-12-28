// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import { FEATURES } from '../../src/features/index.js';
import { ConfigSchema } from '../../src/config.js';
import { HAProxyResource } from '../../src/resources/services/haproxy/index.js';
import { checkArgs } from '../../src/utils/validate-args.js';

const schema = {
  type: 'object',
  properties: {
    id: { type: 'string' }, port: { type: 'number' }, on: { type: 'boolean' },
    proto: { type: 'string', enum: ['tcp', 'udp'] }, block: { type: 'string', enum: ['0', '1'] },
    tags: { type: 'array', items: { type: 'string' } },
    tiers: { type: 'array', items: { type: 'array', items: { type: 'string' } } },
    servers: { type: 'array', items: { type: 'object', properties: { name: { type: 'string' }, port: { type: 'number' } }, required: ['name'] } },
    free: { type: 'object' },
  },
  required: ['id'],
};
const check = (args: Record<string, unknown>) => checkArgs(schema, { id: 'x', ...args });

describe('checkArgs', () => {
  it.each([
    [{ port: '5' }, { port: 5 }],
    [{ port: 0 }, { port: 0 }],
    [{ id: 5 }, { id: '5' }],
    [{ on: 'true' }, { on: true }],
    [{ on: 'false' }, { on: false }],
    [{ on: '0' }, { on: false }],
    [{ on: 1 }, { on: true }],
    [{ proto: 'TCP' }, { proto: 'tcp' }],
    [{ block: true }, { block: '1' }],
    [{ block: 0 }, { block: '0' }],
    [{ tags: 'a' }, { tags: ['a'] }],
    [{ tags: '["a","b"]' }, { tags: ['a', 'b'] }],
    [{ tags: [] }, { tags: [] }],
    [{ servers: [{ name: 'a', port: '80' }] }, { servers: [{ name: 'a', port: 80 }] }],
    [{ free: { any: { thing: null } } }, { free: { any: { thing: null } } }],
    [{ port: '' }, { port: '' }],     // clears a gateway threshold
    [{ proto: '' }, { proto: '' }],
    [{ port: null }, {}],
  ])('accepts %j as %j', (args, expected) => {
    expect(check(args)).toEqual({ args: { id: 'x', ...expected }, errors: [], unknown: [] });
  });

  it.each([
    [{ port: 'http' }, 'port must be a number, got text that is not a number'],
    [{ port: NaN }, 'port must be a number, got a number'],
    [{ port: [80] }, 'port must be a number, got a list'],
    [{ on: 'maybe' }, 'on must be true or false, got other text'],
    [{ on: '' }, 'on must be true or false, got other text'],
    [{ id: ['x'] }, 'id must be text, got a list'],
    [{ id: null }, 'id is required'],
    [{ proto: 'icmp' }, 'proto must be one of "tcp", "udp", got "icmp"'],
    [{ tags: 'a,b' }, 'tags must be a list, got a string'],
    [{ tags: [{}] }, 'tags[0] must be text, got an object'],
    [{ tags: [null] }, 'tags[0] must be text, got null'],
    [{ tiers: ['WAN1', 'WAN2'] }, 'tiers[0] must be a list, got a string'],   // one tier or two?
    [{ servers: [{ port: 80 }] }, 'servers[0].name is required'],
    [{ free: 'text' }, 'free must be an object, got a string'],
  ])('refuses %j', (args, message) => {
    expect(check(args).errors).toContain(message);
  });

  it('names every missing and unknown argument, also in a list of objects', () => {
    expect(checkArgs(schema, {}).errors).toEqual(['id is required']);
    expect(check({ prot: 1, servers: [{ name: 'a', prt: 1 }] }).unknown).toEqual(['prot', 'servers[0].prt']);
    expect(check({ constructor: 'x' }).unknown).toEqual(['constructor']);
  });

  it('does not repeat a value, which can be a secret', () => {
    expect(check({ id: ['hunter2'], port: 'hunter2', on: 'hunter2' }).errors.join()).not.toContain('hunter2');
  });
});

/** An argument value the schema allows. */
function sample(s: any): any {
  if (s.enum) return s.enum.find((v: unknown) => v !== '') ?? s.enum[0];
  if (s.type === 'array') return [sample(s.items)];
  if (s.type === 'object') return Object.fromEntries(Object.entries(s.properties ?? {}).map(([k, v]) => [k, sample(v)]));
  return ({ string: 'x', number: 1, boolean: true } as any)[s.type];
}

/** Stands in for a feature's resources: every method and property exists and answers nothing useful. */
function anything(): any {
  const fn = async () => ({});
  return new Proxy(fn, { get: (_t, key) => (key === 'then' || typeof key === 'symbol' ? undefined : anything()) });
}

describe("every tool's schema", () => {
  const tools = FEATURES.flatMap(f => f.tools);

  it('uses only keywords that checkArgs knows', () => {
    const known = new Set(['type', 'description', 'default', 'properties', 'required', 'enum', 'items', 'additionalProperties']);
    const bad: string[] = [];
    const walk = (s: any, at: string) => {
      bad.push(...Object.keys(s).filter(k => !known.has(k)).map(k => `${at}: ${k}`));
      if (!['string', 'number', 'boolean', 'array', 'object'].includes(s.type)) bad.push(`${at}: type ${s.type}`);
      for (const [k, v] of Object.entries(s.properties ?? {})) walk(v, `${at}.${k}`);
      if (s.items) walk(s.items, `${at}[]`);
    };
    tools.forEach(t => walk(t.inputSchema, t.name));
    expect(bad).toEqual([]);
  });

  it('accepts its own values', () => {
    const bad = tools.map(t => ({ tool: t.name, ...checkArgs(t.inputSchema as any, sample(t.inputSchema)) }))
      .filter(r => r.errors.length || r.unknown.length);
    expect(bad).toEqual([]);
  });

  // An argument the handler reads but the schema lacks would now be refused as unknown.
  // `configure` opens a connection itself; it has its own test below.
  it('declares every argument its handler reads', async () => {
    const undeclared = new Set<string>();
    let read = 0;
    for (const t of tools.filter(x => x.name !== 'configure')) {
      const declared = t.inputSchema.properties ?? {};
      // save: false, or macro_generate_tool writes a file.
      const args = new Proxy({ ...sample(t.inputSchema), ...('save' in declared ? { save: false } : {}) }, {
        get(target, key) {
          if (typeof key === 'string') {
            read++;
            if (!Object.hasOwn(declared, key) && key !== 'toJSON' && key !== 'then') undeclared.add(`${t.name}.${key}`);
          }
          return Reflect.get(target, key);
        },
      });
      const ctx: any = { client: null, ensureInitialized: async () => {}, adoptClient: async () => {}, resourcesOf: () => null, writeDone: (m: string) => m };
      // What the handler makes of the stand-in's answers does not matter here.
      try { await (t.json ?? t.handler)!({ res: anything(), args, ctx } as any); } catch { /* see above */ }
    }
    expect(read).toBeGreaterThan(200);
    expect([...undeclared]).toEqual([]);
  });

  it('declares every setting `configure` takes, except the ones only the environment decides', () => {
    const configure = tools.find(t => t.name === 'configure')!;
    const environment = ['caPath', 'dryRun', 'readOnly'];
    expect(Object.keys(configure.inputSchema.properties!).sort())
      .toEqual(Object.keys(ConfigSchema.shape).filter(k => !environment.includes(k)).sort());
  });

  // The test above sees only top-level arguments; these lists hold objects.
  it.each([
    ['haproxy_backend_create', 'servers', { name: 's', address: '192.0.2.1', port: 80 }, 'enabled'],
    ['haproxy_frontend_create', 'acls', { name: 'a', expression: 'ssl_sni_end', value: '.example.net' }, 'negate'],
  ])('declares every field %s reads from its %s', async (tool, list, item, optional) => {
    const read = new Set<string>();
    const recorded = new Proxy(item, {
      get(target, key) {
        if (typeof key === 'string' && key !== 'toJSON') read.add(key);
        return Reflect.get(target, key);
      },
    });
    const answer = { uuid: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', result: 'saved', status: 'ok', rows: [], backend: { name: 'x', linkedServers: {} } };
    const client = { get: async () => answer, post: async () => answer, isDryRun: () => false };
    const haproxy = new HAProxyResource(client as any);
    const common = { name: 'x', mode: 'tcp', description: '' };
    // Reads after the item was sent do not matter here.
    await (list === 'servers'
      ? haproxy.createBackend({ ...common, balance: 'roundrobin', servers: [recorded] } as any)
      : haproxy.createFrontend({ ...common, bind: '192.0.2.1:443', backend: answer.uuid, acls: [recorded] } as any)).catch(() => undefined);
    expect([...read]).toEqual(expect.arrayContaining([...Object.keys(item), optional]));
    const declared = (tools.find(t => t.name === tool)!.inputSchema.properties as any)[list].items.properties;
    expect([...read].filter(k => !(k in declared) && k !== 'uuid')).toEqual([]);
  });
});
