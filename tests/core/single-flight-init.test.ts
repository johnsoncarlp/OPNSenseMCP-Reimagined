// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Concurrent first tool calls must share one initialization instead of each
// building a client, resources and SSH executor. The stand-in API on
// 127.0.0.1 refuses the start-up probe (so the server starts unconfigured),
// then answers slowly, so the next tool calls overlap.
import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import http from 'http';
import { AddressInfo } from 'net';
import path from 'path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

let api: http.Server;
let client: Client;
let probes = 0;
let probing: (() => void) | undefined;

beforeAll(async () => {
  api = http.createServer((req, res) => {
    req.resume();
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/api/core/firmware/info') {
      probes++;
      if (probes === 1) {               // start-up: refuse, the server starts unconfigured
        res.statusCode = 401;
        res.end(JSON.stringify({ status: 401, message: 'Authentication Failed' }));
        return;
      }
      setTimeout(() => res.end(JSON.stringify({ product_version: '26.1' })), 300);
      return;
    }
    // Plugin probes run after the connection test and are slow too.
    const slow = /haproxy|acmeclient/.test(req.url ?? '');
    if (slow) probing?.();
    setTimeout(() => res.end(JSON.stringify({ rows: [] })), slow ? 300 : 0);
  });
  await new Promise<void>(r => api.listen(0, '127.0.0.1', r));
  const repo = process.cwd();
  const env = Object.fromEntries(Object.entries(process.env).filter(([k, v]) => !k.startsWith('OPNSENSE') && v !== undefined)) as Record<string, string>;
  const transport = new StdioClientTransport({
    command: path.join(repo, 'node_modules/.bin/tsx'), args: [path.join(repo, 'src/index.ts')],
    cwd: repo, stderr: 'ignore',
    env: { ...env, OPNSENSE_HOST: `http://127.0.0.1:${(api.address() as AddressInfo).port}`, OPNSENSE_API_KEY: 'k', OPNSENSE_API_SECRET: 's', BACKUP_ENABLED: 'false', IAC_ENABLED: 'false' },
  });
  client = new Client({ name: 'single-flight-test', version: '0' });
  await client.connect(transport);
}, 60000);

afterAll(async () => {
  await client?.close();
  api?.close();
});

describe('ensureInitialized', () => {
  it('runs one initialization for concurrent first calls', async () => {
    expect(probes).toBe(1);
    const call = () => client.callTool({ name: 'list_kea_subnets', arguments: {} })
      .then(r => JSON.stringify(r.content), e => (e as Error).message);
    // One more call arrives late: connected, but still probing for plugins.
    const late = new Promise<string>(resolve => { probing = () => { probing = undefined; resolve(call()); }; });
    const answers = await Promise.all([...Array.from({ length: 5 }, call), late]);
    expect(probes).toBe(2);
    expect(answers.filter(a => /Cannot read prop|null/.test(a))).toEqual([]);
  }, 30000);
});
