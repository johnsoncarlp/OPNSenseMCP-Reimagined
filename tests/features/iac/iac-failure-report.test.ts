// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// IaC failures must be reported as they are: the engine has no rollback, so
// it must not claim one, and iac_destroy_deployment must not say
// "destroyed" when a delete failed.
import { describe, it, expect, jest, beforeAll, afterAll } from '@jest/globals';
import fs from 'fs';
import http from 'http';
import os from 'os';
import { AddressInfo } from 'net';
import path from 'path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { ExecutionEngine } from '../../../src/execution/engine.js';

const plan = (changes: any[]) => ({
  id: 'plan-1', name: 'test', summary: { create: 0, update: 0, delete: 0, replace: 0 },
  executionWaves: [{ wave: 1, estimatedTime: 1, changes }],
});
const vlanChange = (id: string, tag: number) => ({
  type: 'create',
  resource: { id, name: id, type: 'opnsense:network:vlan', toAPIPayload: () => ({ vlan: { tag: String(tag) } }), fromAPIResponse: () => {}, getOutputs: () => ({}) },
});

describe('ExecutionEngine on failure', () => {
  it('reports no rollback and lists the changes left in place', async () => {
    // The second VLAN's create fails.
    const client = { post: jest.fn(async (_p: string, body?: any) => {
      if (body?.vlan?.tag === '101') throw new Error('Endpoint not found');
      return { result: 'saved', uuid: 'u1', status: 'ok' };
    }) } as any;
    const result = await new ExecutionEngine(client).execute(plan([vlanChange('first', 100), vlanChange('second', 101)]) as any);

    expect(result.success).toBe(false);
    expect(result.rollbackPerformed).toBe(false);
    expect(result.failedChanges?.map(f => f.resourceId)).toEqual(['second']);
    expect(result.leftInPlace?.map(c => c.resourceId)).toEqual(['first']);
  });

  it('succeeds without a left-in-place list when nothing failed', async () => {
    const client = { post: jest.fn(async () => ({ result: 'saved', uuid: 'u1', status: 'ok' })) } as any;
    const result = await new ExecutionEngine(client).execute(plan([vlanChange('only', 100)]) as any);

    expect(result.success).toBe(true);
    expect(result.leftInPlace).toBeUndefined();
  });
});

// iac_destroy_deployment through the real server over stdio, against a
// stand-in API on 127.0.0.1 that refuses every write, with HOME pointed at
// a temporary directory holding one deployment.
describe('iac_destroy_deployment', () => {
  let api: http.Server;
  let client: Client;
  let home: string;
  let stateFile: string;

  beforeAll(async () => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'iac-destroy-'));
    const dir = path.join(home, '.opnsense-mcp', 'state');
    fs.mkdirSync(dir, { recursive: true });
    stateFile = path.join(dir, 'lab.json');
    fs.writeFileSync(stateFile, JSON.stringify({
      id: 'lab', name: 'lab', version: 1, createdAt: '', updatedAt: '', checkpoints: [],
      resources: { guest: { id: 'guest', type: 'opnsense:network:vlan', name: 'Guest', properties: {}, outputs: { uuid: '0b6c1a52-1f0e-4c38-9a1d-6f1e2d3c4b5a' }, dependencies: [] } },
    }));

    api = http.createServer((req, res) => {
      req.resume();
      res.setHeader('Content-Type', 'application/json');
      if (req.method === 'GET') {
        res.end(JSON.stringify(req.url === '/api/core/firmware/info' ? { product_version: '26.1' } : {}));
      } else {
        res.end(JSON.stringify({ result: 'failed' }));
      }
    });
    await new Promise<void>(r => api.listen(0, '127.0.0.1', r));
    const repo = process.cwd();
    const env = Object.fromEntries(Object.entries(process.env).filter(([k, v]) => !k.startsWith('OPNSENSE') && v !== undefined)) as Record<string, string>;
    const transport = new StdioClientTransport({
      command: path.join(repo, 'node_modules/.bin/tsx'), args: [path.join(repo, 'src/index.ts')],
      cwd: repo, stderr: 'ignore',
      env: {
        ...env, HOME: home, USERPROFILE: home,
        OPNSENSE_HOST: `http://127.0.0.1:${(api.address() as AddressInfo).port}`,
        OPNSENSE_API_KEY: 'k', OPNSENSE_API_SECRET: 's', BACKUP_ENABLED: 'false',
      },
    });
    client = new Client({ name: 'iac-destroy-test', version: '0' });
    await client.connect(transport);
  }, 60000);

  afterAll(async () => {
    await client?.close();
    api?.close();
    fs.rmSync(home, { recursive: true, force: true });
  });

  it('does not report success when a delete fails, and keeps the state', async () => {
    const res = await client.callTool({ name: 'iac_destroy_deployment', arguments: { deploymentId: 'lab' } }) as { content: Array<{ text: string }> };
    const text = res.content[0].text;
    expect(text).not.toMatch(/destroyed successfully/);
    expect(text).toMatch(/NOT fully destroyed/);
    expect(text).toMatch(/Execution Failed/);
    expect(fs.existsSync(stateFile)).toBe(true);
  }, 30000);
});
