// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Macro parameter substitution: templates are filled inside string values
// and the call stays valid. Plays a stored macro in the recorder's own dry
// run (calls collected, nothing sent) from a temporary storage directory.
import { describe, it, expect, beforeEach, afterEach } from '@jest/globals';
import { promises as fs } from 'fs';
import os from 'os';
import path from 'path';
import { MacroRecorder } from '../../../src/macro/recorder.js';

const UUID = '0b6c1a52-1f0e-4c38-9a1d-6f1e2d3c4b5a';
let dir: string;

beforeEach(async () => { dir = await fs.mkdtemp(path.join(os.tmpdir(), 'opnsense-mcp-macro-')); });
afterEach(async () => { await fs.rm(dir, { recursive: true, force: true }); });

async function play(calls: any[], parameters: Record<string, any>, defs: any[] = []) {
  const macro = { id: 'm1', name: 'm', description: '', created: new Date(), updated: new Date(), calls, parameters: defs, metadata: {} };
  await fs.writeFile(path.join(dir, 'm1.json'), JSON.stringify(macro));
  const recorder = new MacroRecorder({} as any, dir);
  const results = await recorder.playMacro('m1', { parameters, dryRun: true, stopOnError: true });
  return results.map(r => r.call);
}

const call = (path: string, payload?: any) => ({ id: 'c1', timestamp: 0, method: 'POST', path, payload });

describe('macro parameter substitution', () => {
  it('fills a template inside a string without adding quotes', async () => {
    const [c] = await play([call('/firewall/alias/setItem/{{uuid}}')], { uuid: UUID });
    expect(c.path).toBe(`/firewall/alias/setItem/${UUID}`);
  });

  it('keeps the type of a value that fills a whole string', async () => {
    const [c] = await play([call('/x', { alias: { port: '{{port}}', enabled: '{{on}}', content: '{{hosts}}' } })],
      { port: 8443, on: true, hosts: ['192.0.2.10', '192.0.2.11'] });
    expect(c.payload.alias).toEqual({ port: 8443, enabled: true, content: ['192.0.2.10', '192.0.2.11'] });
  });

  it('cannot inject keys through a value containing quotes', async () => {
    const [c] = await play([call('/x', { alias: { description: 'note: {{text}}' } })], { text: '", "method": "DELETE' });
    expect(c.method).toBe('POST');
    expect(c.payload.alias.description).toBe('note: ", "method": "DELETE');
  });

  it('uses parameter defaults and JSONPath, and leaves unknown templates alone', async () => {
    const [c] = await play([call('/x/{{name}}/{{$.vlan.tag}}/{{missing}}')], { vlan: { tag: 100 } },
      [{ name: 'name', type: 'string', required: false, defaultValue: 'guest', path: '' }]);
    expect(c.path).toBe('/x/guest/100/{{missing}}');
  });
});

describe('macro path parameters (#97)', () => {
  it('encodes a value so it stays one path segment', async () => {
    const [c] = await play([call('/firewall/alias/setItem/{{uuid}}')], { uuid: '../../core/firmware/upgrade' });
    expect(c.path).toBe('/firewall/alias/setItem/..%2F..%2Fcore%2Ffirmware%2Fupgrade');
  });

  it('encodes "?" and "#" too', async () => {
    const [c] = await play([call('/diagnostics/x/{{v}}')], { v: 'a?b#c' });
    expect(c.path).toBe('/diagnostics/x/a%3Fb%23c');
  });

  it('refuses "." and ".." as a path value', async () => {
    await expect(play([call('/firewall/alias/setItem/{{uuid}}')], { uuid: '..' })).rejects.toThrow(/cannot be "\.\."/);
  });

  it('leaves payload values unencoded', async () => {
    const [c] = await play([call('/x/{{id}}', { alias: { content: '{{net}}' } })], { id: 'a1', net: '192.0.2.0/24' });
    expect(c.path).toBe('/x/a1');
    expect(c.payload.alias.content).toBe('192.0.2.0/24');
  });
});
