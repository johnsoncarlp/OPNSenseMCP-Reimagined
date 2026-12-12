// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// `configure` must bind every tool to the firewall it configures. Runs the
// real server over stdio against two local stand-in "firewalls" (plain HTTP
// servers on 127.0.0.1 that answer every API call with an empty object).
import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import http from 'http';
import { AddressInfo } from 'net';
import path from 'path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const repo = process.cwd();

type Fake = { url: string; paths: string[]; server: http.Server };

async function fakeFirewall(): Promise<Fake> {
  const paths: string[] = [];
  const server = http.createServer((req, res) => {
    paths.push(req.url ?? '');
    req.resume();
    req.on('end', () => {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(req.url === '/api/core/firmware/info'
        ? { product_version: '26.1', product_name: 'OPNsense' }
        : {}));
    });
  });
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, paths, server };
}

let a: Fake;
let b: Fake;
let client: Client;

// Tool errors come back as rejections; either way, return the text.
async function call(name: string, args: Record<string, unknown> = {}): Promise<{ isError?: boolean; text: string }> {
  try {
    const r = await client.callTool({ name, arguments: args }) as { isError?: boolean; content: Array<{ text: string }> };
    return { isError: r.isError, text: r.content[0]?.text ?? '' };
  } catch (e) {
    return { isError: true, text: (e as Error).message };
  }
}

beforeAll(async () => {
  a = await fakeFirewall();
  b = await fakeFirewall();
  // No OPNSENSE_* credentials: the documented "start, then configure" flow.
  const env = Object.fromEntries(Object.entries(process.env).filter(([k, v]) => !k.startsWith('OPNSENSE') && v !== undefined)) as Record<string, string>;
  const transport = new StdioClientTransport({
    command: path.join(repo, 'node_modules/.bin/tsx'), args: [path.join(repo, 'src/index.ts')],
    cwd: repo, stderr: 'ignore', env: { ...env, BACKUP_ENABLED: 'false', IAC_ENABLED: 'false' },
  });
  client = new Client({ name: 'configure-test', version: '0' });
  await client.connect(transport);
}, 60000);

afterAll(async () => {
  await client?.close();
  a?.server.close();
  b?.server.close();
});

const configure = (f: Fake) => call('configure', { host: f.url, apiKey: 'k', apiSecret: 's', verifySsl: false });

// One tool from each group the configure path used to skip.
const TOOLS: Array<[string, string]> = [
  ['monit_status', '/api/monit/'],
  ['acme_get_settings', '/api/acmeclient/'],
  ['interface_list_overview', '/api/interfaces/'],
];

describe('configure', () => {
  it('builds every resource when the server started without credentials', async () => {
    const res = await configure(a);
    expect(res.isError).toBeFalsy();
    for (const [tool, prefix] of TOOLS) {
      const r = await call(tool);
      expect(r.text).not.toMatch(/Cannot read properties of null/);
      expect(a.paths.some(p => p.startsWith(prefix))).toBe(true);
    }
  }, 60000);

  it('moves every tool to the newly configured firewall', async () => {
    expect((await configure(b)).isError).toBeFalsy();
    a.paths.length = 0;
    for (const [tool, prefix] of TOOLS) {
      await call(tool);
      expect(b.paths.some(p => p.startsWith(prefix))).toBe(true);
    }
    expect(a.paths).toEqual([]);
  }, 60000);
});
