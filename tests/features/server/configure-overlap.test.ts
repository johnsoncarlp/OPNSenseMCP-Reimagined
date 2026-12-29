// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Overlapping `configure` calls: the last one stays, and the tools on offer
// belong to the firewall the calls go to (#165). Runs the real server over
// stdio against two stand-in firewalls on 127.0.0.1, an old slow one and a
// new fast one.
import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import http from 'http';
import { AddressInfo } from 'net';
import path from 'path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

type Fake = { url: string; paths: string[]; server: http.Server };

async function fakeFirewall(version: string, probeDelay: number): Promise<Fake> {
  const paths: string[] = [];
  const server = http.createServer((req, res) => {
    paths.push(req.url ?? '');
    req.resume();
    res.setHeader('Content-Type', 'application/json');
    const isProbe = /haproxy|acmeclient/.test(req.url ?? '');
    setTimeout(() => res.end(JSON.stringify(req.url === '/api/core/firmware/info' ? { product_version: version } : { rows: [] })), isProbe ? probeDelay : 0);
  });
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, paths, server };
}

let slow251: Fake;
let fast267: Fake;
let client: Client;

beforeAll(async () => {
  slow251 = await fakeFirewall('25.1.12', 300);
  fast267 = await fakeFirewall('26.7.11', 0);
  const repo = process.cwd();
  const env = Object.fromEntries(Object.entries(process.env).filter(([k, v]) => !k.startsWith('OPNSENSE') && v !== undefined)) as Record<string, string>;
  client = new Client({ name: 'configure-overlap-test', version: '0' });
  await client.connect(new StdioClientTransport({
    command: path.join(repo, 'node_modules/.bin/tsx'), args: [path.join(repo, 'src/index.ts')],
    cwd: repo, stderr: 'ignore', env: { ...env, BACKUP_ENABLED: 'false', IAC_ENABLED: 'false' },
  }));
}, 60000);

afterAll(async () => {
  await client?.close();
  slow251?.server.close();
  fast267?.server.close();
});

const configure = (f: Fake) => client.callTool({ name: 'configure', arguments: { host: f.url, apiKey: 'k', apiSecret: 's', verifySsl: false } });
// create_gateway_group needs 26.7.
const offersGatewayGroups = async () => (await client.listTools()).tools.some(t => t.name === 'create_gateway_group');
async function talksTo(): Promise<Fake | undefined> {
  slow251.paths.length = fast267.paths.length = 0;
  await client.callTool({ name: 'list_kea_subnets', arguments: {} }).catch(() => undefined);
  return [slow251, fast267].find(f => f.paths.some(p => p.includes('/kea/')));
}

describe('overlapping configure calls', () => {
  it('end on the new firewall with its tools when it was asked for last', async () => {
    await Promise.all([configure(slow251), configure(fast267)]);
    expect(await talksTo()).toBe(fast267);
    expect(await offersGatewayGroups()).toBe(true);
  }, 30000);

  it('end on the old firewall with its tools when it was asked for last', async () => {
    await Promise.all([configure(fast267), configure(slow251)]);
    expect(await talksTo()).toBe(slow251);
    expect(await offersGatewayGroups()).toBe(false);
  }, 30000);

  it('keep the first connection when the second fails, and do not block a later one', async () => {
    await configure(fast267);
    const refused = { ...slow251, url: 'http://127.0.0.1:9' };
    const [, second] = await Promise.allSettled([configure(fast267), configure(refused)]);
    expect(second).toEqual({ status: 'rejected', reason: expect.objectContaining({ message: expect.stringMatching(/ECONNREFUSED/) }) });
    expect(await talksTo()).toBe(fast267);
    expect(await offersGatewayGroups()).toBe(true);
    await configure(slow251);
    expect(await talksTo()).toBe(slow251);
  }, 30000);
});
