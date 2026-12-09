// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Pins what the server exposes and how every tool answers, so a refactor of
// the tool definitions or the dispatch (#29) cannot change either unnoticed.
// Runs the real server over stdio and compares with
// tests/fixtures/tool-snapshot.json:
// - ListTools in full (names, descriptions, input schemas, in order), and the
//   tool names in read-only mode, without SSH and with IaC disabled;
// - the result or error of calling every tool with no arguments: unconfigured,
//   unconfigured in read-only mode, and configured against a local stand-in
//   firewall (answers every API call with an empty object) in dry-run mode.
// After an intended change, regenerate the fixture with
//   UPDATE_TOOL_SNAPSHOT=1 npm test -- tests/unit/tool-snapshot.test.ts
// and review its diff.
import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import http from 'http';
import { AddressInfo } from 'net';
import path from 'path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const repo = process.cwd();   // npm test runs from the repo root
const fixture = path.join(repo, 'tests/fixtures/tool-snapshot.json');

type Tool = { name: string; description?: string; inputSchema: any };
type Snapshot = {
  tools: Tool[];
  readOnlyNames: string[];
  noSshNames: string[];
  noIacNames: string[];
  calls: Record<string, Record<string, unknown>>;
};

let home: string;
let fake: http.Server;
let fakeUrl: string;

function baseEnv(): Record<string, string> {
  return Object.fromEntries(Object.entries(process.env)
    .filter(([k, v]) => !k.startsWith('OPNSENSE') && !['IAC_ENABLED', 'BACKUP_ENABLED', 'BACKUP_PATH', 'MACRO_STORAGE_PATH'].includes(k) && v !== undefined)) as Record<string, string>;
}

async function withServer<T>(env: Record<string, string>, fn: (c: Client) => Promise<T>): Promise<T> {
  const transport = new StdioClientTransport({
    command: path.join(repo, 'node_modules/.bin/tsx'), args: [path.join(repo, 'src/index.ts')],
    cwd: repo, stderr: 'ignore', env: { ...baseEnv(), HOME: home, ...env },
  });
  const client = new Client({ name: 'snapshot-test', version: '0' });
  await client.connect(transport);
  try {
    return await fn(client);
  } finally {
    await client.close();
  }
}

// Ids, times and the stand-in's port differ between runs.
function normalize(text: string): string {
  return text
    .replaceAll(fakeUrl, 'http://FAKE')
    .replaceAll(home, '/HOME')
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<uuid>')
    .replace(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z?/g, '<time>')
    .replace(/\b1\d{12}\b/g, '<ms>');
}

async function callAll(client: Client, names: string[]): Promise<Record<string, unknown>> {
  const out: Record<string, unknown> = {};
  for (const name of names) {
    try {
      const r = await client.callTool({ name, arguments: {} }, undefined, { timeout: 15000 }) as { isError?: boolean; content: Array<{ type: string; text?: string }> };
      out[name] = { isError: r.isError ?? false, content: r.content.map(c => ({ ...c, text: normalize(c.text ?? '') })) };
    } catch (e) {
      out[name] = { error: normalize((e as Error).message) };
    }
  }
  return out;
}

async function take(): Promise<Snapshot> {
  const ssh = { OPNSENSE_SSH_HOST: '192.0.2.1', OPNSENSE_SSH_PASSWORD: 'unused' };
  const tools = await withServer(ssh, async c => (await c.listTools()).tools as Tool[]);
  const names = tools.map(t => t.name);
  const readOnlyNames = await withServer({ ...ssh, OPNSENSE_READ_ONLY: 'true' }, async c => (await c.listTools()).tools.map(t => t.name));
  const noSshNames = await withServer({}, async c => (await c.listTools()).tools.map(t => t.name));
  const noIacNames = await withServer({ ...ssh, IAC_ENABLED: 'false' }, async c => (await c.listTools()).tools.map(t => t.name));

  const calls: Snapshot['calls'] = {};
  calls.unconfigured = await withServer({ BACKUP_ENABLED: 'false' }, c => callAll(c, names));
  calls.readOnly = await withServer({ BACKUP_ENABLED: 'false', OPNSENSE_READ_ONLY: 'true' }, c => callAll(c, names));
  calls.dryRun = await withServer({ BACKUP_ENABLED: 'false', OPNSENSE_DRY_RUN: 'true' }, async c => {
    await c.callTool({ name: 'configure', arguments: { host: fakeUrl, apiKey: 'k', apiSecret: 's', verifySsl: false } });
    return callAll(c, names.filter(n => n !== 'configure'));
  });
  return { tools, readOnlyNames, noSshNames, noIacNames, calls };
}

let snapshot: Snapshot;

beforeAll(async () => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'tool-snapshot-'));
  fake = http.createServer((req, res) => {
    req.resume();
    req.on('end', () => {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(req.url === '/api/core/firmware/info'
        ? { product_version: '26.1', product_name: 'OPNsense' }
        : {}));
    });
  });
  await new Promise<void>(r => fake.listen(0, '127.0.0.1', r));
  fakeUrl = `http://127.0.0.1:${(fake.address() as AddressInfo).port}`;
  snapshot = await take();
  if (process.env.UPDATE_TOOL_SNAPSHOT === '1') {
    fs.mkdirSync(path.dirname(fixture), { recursive: true });
    fs.writeFileSync(fixture, JSON.stringify(snapshot, null, 2) + '\n');
  }
}, 600000);

afterAll(async () => {
  await new Promise(r => fake.close(r));
  fs.rmSync(home, { recursive: true, force: true });
});

describe('tool snapshot', () => {
  const expected = (): Snapshot => JSON.parse(fs.readFileSync(fixture, 'utf8'));

  it('lists the same tools, in the same order, with the same descriptions and schemas', () => {
    expect(snapshot.tools).toEqual(expected().tools);
  });

  it('hides the same tools in read-only mode, without SSH and without IaC', () => {
    const e = expected();
    expect(snapshot.readOnlyNames).toEqual(e.readOnlyNames);
    expect(snapshot.noSshNames).toEqual(e.noSshNames);
    expect(snapshot.noIacNames).toEqual(e.noIacNames);
  });

  it.each(['unconfigured', 'readOnly', 'dryRun'])('answers every tool call the same way (%s)', mode => {
    expect(snapshot.calls[mode]).toEqual(expected().calls[mode]);
  });
});
