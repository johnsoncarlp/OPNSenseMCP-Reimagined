// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Separate read and write keys (#185): the real server against a stand-in API
// on 127.0.0.1 that records which key each request came with.
import { describe, it, expect, beforeAll, afterAll, beforeEach } from '@jest/globals';
import fs from 'node:fs';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { TOOLS } from '../../src/features/index.js';

let api: http.Server;
let sent: string[] = [];
let refuse: RegExp | null = null;
const macros = fs.mkdtempSync(path.join(os.tmpdir(), 'keys-macros-'));

beforeAll(async () => {
  api = http.createServer((req, res) => {
    req.resume();
    const key = Buffer.from(String(req.headers.authorization).slice(6), 'base64').toString().split(':')[0];
    sent.push(`${key} ${req.method} ${req.url}`);
    res.setHeader('Content-Type', 'application/json');
    if (key === 'bad') { res.statusCode = 401; res.end('{"status":401,"message":"Authentication Failed"}'); return; }
    if (refuse?.test(`${key} ${req.url}`)) { res.statusCode = 403; res.end('{"status":403,"message":"Forbidden"}'); return; }
    res.end(JSON.stringify(req.url === '/api/core/firmware/info' ? { product_version: '26.7.1' } : { rows: [], result: 'ok', response: 'x', status: 'ok' }));
  });
  await new Promise<void>(r => api.listen(0, '127.0.0.1', r));
});
afterAll(() => { api.close(); fs.rmSync(macros, { recursive: true, force: true }); });
beforeEach(() => { sent = []; refuse = null; });

const host = () => `http://127.0.0.1:${(api.address() as AddressInfo).port}`;
async function withServer(extra: Record<string, string>, run: (call: (name: string, args?: object) => Promise<string>) => Promise<void>) {
  const client = new Client({ name: 'test', version: '1' });
  await client.connect(new StdioClientTransport({
    command: path.join(process.cwd(), 'node_modules/.bin/tsx'), args: [path.join(process.cwd(), 'src/index.ts')], stderr: 'ignore',
    env: { PATH: process.env.PATH!, HOME: process.env.HOME!, NODE_OPTIONS: '', MACRO_STORAGE_PATH: macros,
      OPNSENSE_HOST: host(), OPNSENSE_API_KEY: 'write', OPNSENSE_API_SECRET: 's', ...extra },
  }));
  try {
    await run((name, args = {}) => client.callTool({ name, arguments: args as Record<string, unknown> })
      .then(r => (r.content as any)[0].text as string, e => (e as Error).message));
  } finally { await client.close(); }
}
const two = { OPNSENSE_READ_API_KEY: 'read', OPNSENSE_READ_API_SECRET: 's' };
/** The keys used for a tool's requests, once connected. */
const keysOf = async (call: (n: string, a?: object) => Promise<string>, name: string, args = {}) => { sent = []; await call(name, args); return [...new Set(sent.map(x => x.split(' ')[0]))]; };

describe('which key a tool uses', () => {
  it('read for every tool that only looks, but for those that save settings first', () => {
    for (const t of TOOLS) expect(`${t.definition.name}: ${t.key}`).toBe(`${t.definition.name}: ${t.level === 'read' && !['ping_host', 'traceroute_host', 'port_probe'].includes(t.definition.name) ? 'read' : 'write'}`);
  });

  it('sends reads with the read key and changes with the write key', async () => {
    await withServer(two, async call => {
      expect(await keysOf(call, 'list_firewall_aliases')).toEqual(['read']);
      expect(await keysOf(call, 'port_probe', { host: '192.0.2.1', port: 1 })).toEqual(['write']);
      expect(await keysOf(call, 'clear_firewall_states', { filter: '192.0.2.1' })).toEqual(['write']);
      expect(JSON.parse(await call('test_connection')).keys).toEqual({ read: 'works', write: 'works' });
    });
  }, 30000);

  it('never repeats a refused read with the write key', async () => {
    refuse = /^read .*alias/;
    await withServer(two, async call => {
      sent = [];
      expect(await call('list_firewall_aliases')).toMatch(/Forbidden.*refused for the read key, OPNSENSE_READ_API_KEY/);
      expect(sent.filter(x => x.startsWith('write'))).toEqual([]);
    });
  }, 30000);

  it('picks the key per step of a macro', async () => {
    await withServer(two, async call => {
      await call('macro_start_recording', { name: 'm', description: 'd' });
      await call('list_firewall_aliases');
      await call('clear_firewall_states', { filter: '192.0.2.1' });
      const id = /ID: (\S+)/.exec(await call('macro_stop_recording'))![1];
      sent = [];
      await call('macro_play', { id });
      expect(sent.length).toBeGreaterThan(1);
      for (const x of sent) expect(x).toMatch(/kill_states/.test(x) ? /^write/ : /^read/);
    });
  }, 30000);

  it.each([[{ OPNSENSE_READ_ONLY: 'true' }], [{ OPNSENSE_ROLE: 'viewer' }]])('does not use the write key with %j', async extra => {
    await withServer({ ...two, ...extra }, async call => {
      expect(await keysOf(call, 'list_firewall_aliases')).toEqual(['read']);
      // A job on the firewall (#238): refused, so it sends nothing with either key.
      expect(await keysOf(call, 'port_probe', { host: '192.0.2.1', port: 1 })).toEqual([]);
      expect(JSON.parse(await call('test_connection')).keys.write).toMatch(/^not used/);
    });
  }, 30000);

  it('reports success for a key without "System: Firmware", with the version read another way (#232)', async () => {
    refuse = /^read \/api\/core\/firmware/;
    await withServer(two, async call => {
      const r = JSON.parse(await call('test_connection'));
      expect(r).toMatchObject({ success: true, keys: { read: 'works', write: 'works' } });
      expect(r.note).toMatch(/System: Firmware/);
      expect(r).not.toHaveProperty('statusCode');
    });
  }, 30000);

  it('uses the one key for everything when there is one', async () => {
    await withServer({}, async call => {
      refuse = /^write .*alias/;
      expect(await call('list_firewall_aliases')).not.toMatch(/read key/);
      refuse = null;
      expect(await keysOf(call, 'list_firewall_aliases')).toEqual(['write']);
      expect(JSON.parse(await call('test_connection'))).not.toHaveProperty('keys');
    });
  }, 30000);

  it.each([
    [{ OPNSENSE_READ_API_KEY: 'read' }, /only one is set/],
    [{ OPNSENSE_READ_API_KEY: 'bad', OPNSENSE_READ_API_SECRET: 's' }, /read key .* does not work/],
  ])('does not go on with one key when the second is wrong: %j', async (extra, message) => {
    await withServer(extra, async call => {
      sent = [];
      expect(await call('list_firewall_aliases')).toMatch(message);
      expect(sent.filter(x => /alias/.test(x))).toEqual([]);
    });
  }, 30000);

  it('configure replaces both keys', async () => {
    await withServer(two, async call => {
      await call('configure', { host: host(), apiKey: 'new', apiSecret: 's' });
      expect(await keysOf(call, 'list_firewall_aliases')).toEqual(['new']);
      expect(await keysOf(call, 'clear_firewall_states', { filter: '192.0.2.1' })).toEqual(['new']);
    });
  }, 30000);
});
