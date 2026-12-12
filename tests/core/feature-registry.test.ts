// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// defineFeature and the registry built from it (#154), with a made-up feature.
import { describe, it, expect } from '@jest/globals';
import type { OPNSenseAPIClient } from '../../src/api/client.js';
import { defineFeature, required, type Feature, type ToolRequires } from '../../src/features/define.js';
import { buildFeatureResources, gateTables, mcpResources, pluginProbes, registerFeatures, toolWrites } from '../../src/features/registry.js';
import { featureHarness } from '../helpers/feature-harness.js';

class Widgets {
  constructor(private client: OPNSenseAPIClient) {}
  list() { return this.client.get('/widget/list'); }
  add(name: unknown) { return this.client.post('/widget/add', { name }); }
}

const schema = { type: 'object' as const, properties: {} };
const text = (t: unknown) => ({ content: [{ type: 'text' as const, text: JSON.stringify(t) }] });

const widgets = defineFeature({
  name: 'widgets',
  title: 'Widgets',
  plugins: { 'os-widget': '/widget/get' },
  resources: ({ client }) => ({ widgets: new Widgets(client) }),
  tools: [
    { name: 'list_widgets', description: 'List the widgets', inputSchema: schema, writes: 'none', requires: { minVersion: '24.1', plugin: 'os-widget' },
      handler: async ({ res }) => text(await res.widgets.list()) },
    { name: 'add_widget', description: 'Add one widget', inputSchema: schema, writes: 'firewall', requires: { sshBefore: '26.1.11' },
      handler: async ({ res, args, ctx }) => { await res.widgets.add(args.name); return text(ctx.writeDone(`added ${args.name}`)); } },
  ],
});

const broken = (requires: ToolRequires): Feature => defineFeature({
  name: 'broken', title: 'Broken', resources: () => ({}),
  tools: [{ name: 'x', description: 'x', inputSchema: schema, writes: 'none', requires, handler: async () => text('') }],
});

describe('feature registry', () => {
  it('lists the tools in order, with only the MCP definition fields', () => {
    expect(registerFeatures([widgets]).map(t => t.definition)).toEqual([
      { name: 'list_widgets', description: 'List the widgets', inputSchema: schema },
      { name: 'add_widget', description: 'Add one widget', inputSchema: schema },
    ]);
  });

  it('derives the write and gate tables from the tools', () => {
    const tools = registerFeatures([widgets]);
    expect(toolWrites(tools)).toEqual({ list_widgets: 'none', add_widget: 'firewall' });
    expect(pluginProbes([widgets])).toEqual({ 'os-widget': '/widget/get' });
    expect(gateTables(tools)).toEqual({
      minVersions: { list_widgets: '24.1' },
      plugins: { list_widgets: 'os-widget' },
      sshBefore: { add_widget: '26.1.11' },
      partlySshBefore: {},
      configReadBefore: {},
      ssh: {},
    });
  });

  it('refuses duplicates, unknown plugins and bad versions', () => {
    expect(() => registerFeatures([widgets, widgets])).toThrow(/Feature widgets is registered twice/);
    expect(() => registerFeatures([widgets, { ...widgets, name: 'copy' }])).toThrow(/list_widgets is defined twice/);
    expect(() => registerFeatures([broken({ plugin: 'os-nope' })])).toThrow(/no probe/);
    expect(() => registerFeatures([broken({ minVersion: 'soon' })])).toThrow(/not an OPNsense release/);
  });
});

describe('how a tool runs', () => {
  const modes = defineFeature({
    name: 'modes', title: 'Modes',
    resources: ({ client }) => ({ widgets: new Widgets(client) }),
    tools: [
      { name: 'json_widgets', description: 'x', inputSchema: schema, writes: 'none', json: ({ res }) => res.widgets.list() },
      { name: 'json_add', description: 'x', inputSchema: schema, writes: 'firewall', json: async ({ res, args }) => res.widgets.add(required(args, 'name')) },
      { name: 'offline', description: 'x', inputSchema: schema, writes: 'none', connect: false, handler: async ({ res }) => text(res === null ? 'no connection' : 'connected') },
    ],
    mcpResources: [{ uri: 'opnsense://widgets', name: 'Widgets', description: 'x', read: ({ res }) => res.widgets.list() }],
  });

  it('answers the value of `json` as JSON, and names the tool in an error', async () => {
    expect(await featureHarness(modes, { api: { 'GET /widget/list': [{ id: 1 }] } }).text('json_widgets')).toBe(JSON.stringify([{ id: 1 }], null, 2));
    expect(await featureHarness(modes).text('json_widgets')).toMatch(/json_widgets failed: /);
  });

  it('keeps argument errors as they are and says what a dry run would have done', async () => {
    expect(await featureHarness(modes).text('json_add')).toMatch(/: name is required$/);
    expect(await featureHarness(modes, { dryRun: true }).text('json_add', { name: 'a' })).toMatch(/^DRY RUN: .*json_add \{"name":"a"\}/);
  });

  it('connects first, except for a tool with connect: false', async () => {
    const ctx: any = { ensureInitialized: async () => { throw new Error('cannot connect'); }, resourcesOf: () => null };
    const tool = (name: string) => registerFeatures([modes]).find(t => t.definition.name === name)!;
    await expect(tool('json_widgets').handler(ctx, {})).rejects.toThrow('cannot connect');
    expect(await tool('offline').handler(ctx, undefined)).toEqual(text('no connection'));
  });

  it('collects the opnsense:// resources, and refuses a URI used twice', () => {
    expect([...mcpResources([widgets, modes]).keys()]).toEqual(['opnsense://widgets']);
    expect(() => mcpResources([modes, { ...modes, name: 'copy' }])).toThrow(/opnsense:\/\/widgets is defined twice/);
  });

  it('builds no resources for a feature that is off', () => {
    const resources = () => { throw new Error('built'); };
    const off = defineFeature({ name: 'off', title: 'Off', disabled: () => 'off', resources, tools: [] });
    expect(buildFeatureResources([off], {} as any).size).toBe(0);
  });
});

describe('feature harness', () => {
  it('runs a handler with its own resources against the fake API', async () => {
    const h = featureHarness(widgets, { api: { 'GET /widget/list': [{ id: 1 }], 'POST /widget/add': { result: 'saved' } } });
    expect(await h.text('list_widgets')).toBe('[{"id":1}]');
    expect(await h.text('add_widget', { name: 'a' })).toContain('✅ added a');
    expect(h.requests).toEqual([
      { method: 'GET', path: '/widget/list', body: undefined },
      { method: 'POST', path: '/widget/add', body: { name: 'a' } },
    ]);
  });

  it('sends nothing in dry-run and read-only mode', async () => {
    const dry = featureHarness(widgets, { dryRun: true });
    expect(await dry.text('add_widget', { name: 'a' })).toContain('DRY RUN');
    const ro = featureHarness(widgets, { readOnly: true });
    expect(await ro.text('add_widget', { name: 'a' })).toMatch(/read-only/i);
    expect([...dry.requests, ...ro.requests]).toEqual([]);
  });

  it('turns a call without a fake reply into an error, not an empty answer', async () => {
    expect(await featureHarness(widgets).text('list_widgets')).toMatch(/not found|no fake reply/i);
  });
});
