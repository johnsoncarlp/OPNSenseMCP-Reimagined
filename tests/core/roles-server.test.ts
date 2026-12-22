// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// The real server with OPNSENSE_ROLE set, against a stand-in API on 127.0.0.1.
import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const TSX = path.join(process.cwd(), 'node_modules/.bin/tsx');
const INDEX = path.join(process.cwd(), 'src/index.ts');
let api: http.Server;
const posts: string[] = [];

beforeAll(async () => {
  api = http.createServer((req, res) => {
    req.resume();
    if (req.method === 'POST') posts.push(req.url ?? '');
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(req.url === '/api/core/firmware/info' ? { product_version: '26.7.1' } : { rows: [] }));
  });
  await new Promise<void>(r => api.listen(0, '127.0.0.1', r));
});
afterAll(() => { api.close(); });

const env = (extra: Record<string, string>) => ({
  PATH: process.env.PATH!, HOME: process.env.HOME!, NODE_OPTIONS: '',
  OPNSENSE_HOST: `http://127.0.0.1:${(api.address() as AddressInfo).port}`, OPNSENSE_API_KEY: 'k', OPNSENSE_API_SECRET: 's', ...extra,
});

async function connect(extra: Record<string, string>) {
  const transport = new StdioClientTransport({ command: TSX, args: [INDEX], env: env(extra), stderr: 'pipe' });
  let log = '';
  transport.stderr?.on('data', d => { log += d; });
  const client = new Client({ name: 'test', version: '1' });
  await client.connect(transport);
  const tools = (await client.listTools()).tools.map(t => t.name);
  const call = (name: string, args = {}) => client.callTool({ name, arguments: args })
    .then(r => (r.content as any)[0].text as string, e => (e as Error).message);
  return { client, tools, call, log: () => log };
}

describe('the server with a role', () => {
  it('dns-admin: lists only its tools and resources, and refuses the others by name', async () => {
    const s = await connect({ OPNSENSE_ROLE: 'dns-admin' });
    try {
      expect(s.tools).toContain('test_connection');
      expect(s.tools).toContain('block_domain');
      for (const t of ['configure', 'list_firewall_rules', 'create_backup']) expect(s.tools).not.toContain(t);
      expect(await s.call('delete_firewall_rule', { uuid: 'x' })).toContain('firewall-rules:change');
      expect(await s.call('configure', { host: 'x', apiKey: 'k', apiSecret: 's' })).toContain('server:admin');
      expect(JSON.parse(await s.call('test_connection'))).toMatchObject({ role: 'dns-admin', mode: 'normal' });
      expect((await s.client.listResources()).resources.map(r => r.uri)).toEqual(['opnsense://status', 'opnsense://dns/blocklist']);
      await expect(s.client.readResource({ uri: 'opnsense://firewall/rules' })).rejects.toThrow('firewall-rules:read');
      expect(posts).toEqual([]);
      expect(s.log()).not.toContain('No role is set');
    } finally { await s.client.close(); }
  }, 30000);

  it('read-only mode caps every role', async () => {
    const s = await connect({ OPNSENSE_ROLE: 'admin', OPNSENSE_READ_ONLY: 'true' });
    try {
      expect(s.tools).not.toContain('create_firewall_rule');
      expect(await s.call('delete_firewall_rule', { uuid: 'x' })).toContain('read-only mode');
    } finally { await s.client.close(); }
  }, 30000);

  it('no role: every tool, and one warning on stderr', async () => {
    const s = await connect({});
    try {
      for (const t of ['configure', 'create_firewall_rule', 'create_backup']) expect(s.tools).toContain(t);
      expect(s.log().match(/No role is set/g)).toHaveLength(1);
    } finally { await s.client.close(); }
  }, 30000);

  it.each(['viwer', ''])('does not start with OPNSENSE_ROLE=%j', value => {
    const r = spawnSync(TSX, [INDEX], { env: env({ OPNSENSE_ROLE: value }), encoding: 'utf8', timeout: 20000, input: '' });
    expect(r.status).toBe(1);
    expect(r.stderr).toContain('did not start');
    expect(r.stdout).toBe('');
  }, 30000);
});
