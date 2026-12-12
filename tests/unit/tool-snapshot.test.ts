// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Pins what the server exposes and how every tool answers, so a change to one
// tool or to the dispatch cannot alter others unnoticed. Runs the real server
// over stdio and compares with one fixture per feature,
// tests/fixtures/tools/<feature>.json, holding for each of its tools, in order:
// - the ListTools entry (name, description, input schema);
// - what it declares: what it writes, its version, plugin and SSH gates;
// - the setups it is hidden in: read-only mode, without SSH, IaC disabled;
// - the result or error of calling it with no arguments: unconfigured,
//   unconfigured in read-only mode, and configured against a local stand-in
//   firewall (answers every API call with an empty object) in dry-run mode;
// and its opnsense:// resources: the ListResources entry and the answer to
// reading it in the same three setups.
// Loops over the registry: a new tool only needs its feature's fixture updated. After an intended change, regenerate the fixtures with
//   UPDATE_TOOL_SNAPSHOT=1 npm test -- tool-snapshot
// and review the diff.
import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import http from 'http';
import { AddressInfo } from 'net';
import path from 'path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { FEATURES, MCP_RESOURCES, TOOLS_BY_NAME } from '../../src/features/index.js';

const repo = process.cwd();   // npm test runs from the repo root
const fixtures = path.join(repo, 'tests/fixtures');
const featureFixture = (feature: string) => path.join(fixtures, 'tools', `${feature}.json`);

const MODES = ['unconfigured', 'readOnly', 'dryRun'] as const;
type ByMode = Record<string, Record<string, unknown>>;
type Tool = { name: string; description?: string; inputSchema: any };
type FeatureSnapshot = {
  plugins?: Readonly<Record<string, string>>;
  tools: Array<Tool & { writes: string; requires: object; hidden: string[]; calls: Record<string, unknown> }>;
  resources: Array<{ uri: string; hidden: string[]; reads: Record<string, unknown> }>;
};
type Snapshot = { features: Record<string, FeatureSnapshot>; unknownResource: Record<string, unknown> };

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

// An unknown URI last, for the server's answer to one.
const readAll = async (client: Client, uris: string[]): Promise<Record<string, unknown>> => {
  const out: Record<string, unknown> = {};
  for (const uri of [...uris, 'opnsense://nope']) {
    try {
      const r = await client.readResource({ uri }) as { contents: Array<{ text?: string }> };
      out[uri] = r.contents.map(c => ({ ...c, text: normalize(c.text ?? '') }));
    } catch (e) {
      out[uri] = { error: normalize((e as Error).message) };
    }
  }
  return out;
};

async function take(): Promise<Snapshot> {
  const ssh = { OPNSENSE_SSH_HOST: '192.0.2.1', OPNSENSE_SSH_PASSWORD: 'unused' };
  const tools = await withServer(ssh, async c => (await c.listTools()).tools as Tool[]);
  const names = tools.map(t => t.name);
  const resources = await withServer(ssh, async c => (await c.listResources()).resources);
  const uris = resources.map(r => r.uri);
  const readOnlyNames = await withServer({ ...ssh, OPNSENSE_READ_ONLY: 'true' }, async c => (await c.listTools()).tools.map(t => t.name));
  const noSshNames = await withServer({}, async c => (await c.listTools()).tools.map(t => t.name));
  const [noIacNames, noIacResources] = await withServer({ ...ssh, IAC_ENABLED: 'false' }, async c => [
    (await c.listTools()).tools.map(t => t.name), (await c.listResources()).resources.map(r => r.uri),
  ]);

  const calls: ByMode = {};
  const reads: ByMode = {};
  calls.unconfigured = await withServer({ BACKUP_ENABLED: 'false' }, async c => {
    reads.unconfigured = await readAll(c, uris);
    return callAll(c, names);
  });
  calls.readOnly = await withServer({ BACKUP_ENABLED: 'false', OPNSENSE_READ_ONLY: 'true' }, async c => {
    reads.readOnly = await readAll(c, uris);
    return callAll(c, names);
  });
  calls.dryRun = await withServer({ BACKUP_ENABLED: 'false', OPNSENSE_DRY_RUN: 'true' }, async c => {
    await c.callTool({ name: 'configure', arguments: { host: fakeUrl, apiKey: 'k', apiSecret: 's', verifySsl: false } });
    reads.dryRun = await readAll(c, uris);
    return callAll(c, names.filter(n => n !== 'configure'));
  });
  const hidden = { readOnly: readOnlyNames, noSsh: noSshNames, noIac: noIacNames };
  const features: Snapshot['features'] = {};
  for (const f of FEATURES) {
    features[f.name] = {
      plugins: f.plugins,
      tools: [],
      resources: resources.filter(r => MCP_RESOURCES.get(r.uri)?.feature === f).map(r => ({
        ...r,
        hidden: noIacResources.includes(r.uri) ? [] : ['noIac'],
        reads: Object.fromEntries(MODES.map(m => [m, reads[m][r.uri]])),
      })),
    };
    for (const t of tools.filter(t => TOOLS_BY_NAME.get(t.name)?.feature === f)) {
      const { writes, requires } = TOOLS_BY_NAME.get(t.name)!;
      features[f.name].tools.push({
        ...t, writes, requires,
        hidden: Object.entries(hidden).filter(([, names]) => !names.includes(t.name)).map(([setup]) => setup),
        calls: Object.fromEntries(MODES.filter(m => t.name in calls[m]).map(m => [m, calls[m][t.name]])),
      });
    }
  }
  return { features, unknownResource: Object.fromEntries(MODES.map(m => [m, reads[m]['opnsense://nope']])) };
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
    fs.rmSync(path.join(fixtures, 'tools'), { recursive: true, force: true });
    fs.mkdirSync(path.join(fixtures, 'tools'), { recursive: true });
    const write = (file: string, data: unknown) => fs.writeFileSync(file, JSON.stringify(data, null, 2) + '\n');
    for (const [name, data] of Object.entries(snapshot.features)) write(featureFixture(name), data);
  }
}, 600000);

afterAll(async () => {
  await new Promise(r => fake.close(r));
  fs.rmSync(home, { recursive: true, force: true });
});

const read = (file: string) => JSON.parse(fs.readFileSync(file, 'utf8'));

describe('tool snapshot', () => {
  describe.each(FEATURES.map(f => f.name))('%s', feature => {
    it('lists the same tools, in the same order, declaring the same and hidden in the same setups', () => {
      const listed = (s: FeatureSnapshot) => s.tools.map(t => ({ ...t, calls: undefined }));
      expect(listed(snapshot.features[feature])).toEqual(listed(read(featureFixture(feature))));
    });

    it('offers the same opnsense:// resources, answered the same way, and the same plugin probes', () => {
      const { resources, plugins } = read(featureFixture(feature));
      expect(snapshot.features[feature].resources).toEqual(resources);
      expect(snapshot.features[feature].plugins).toEqual(plugins);
    });

    it.each(MODES)('answers every call the same way (%s)', mode => {
      const answers = (s: FeatureSnapshot) => Object.fromEntries(s.tools.map(t => [t.name, t.calls[mode]]));
      expect(answers(snapshot.features[feature])).toEqual(answers(read(featureFixture(feature))));
    });
  });

  it('has no fixture for a feature that does not exist', () => {
    expect(fs.readdirSync(path.join(fixtures, 'tools')).sort()).toEqual(FEATURES.map(f => `${f.name}.json`).sort());
  });

  it('refuses to read an unknown opnsense:// resource', () => {
    expect(snapshot.unknownResource.dryRun).toEqual({ error: expect.stringContaining('Unknown resource: opnsense://nope') });
  });
});
