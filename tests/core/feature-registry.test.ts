// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// defineFeature and the registry built from it (#154), with a made-up feature.
import { describe, it, expect } from '@jest/globals';
import type { OPNSenseAPIClient } from '../../src/api/client.js';
import { defineFeature, type Feature, type ToolRequires } from '../../src/features/define.js';
import { gateTables, pluginProbes, registerFeatures, toolWrites } from '../../src/features/registry.js';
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
