// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// download_packet_capture refuses the old `path` argument instead of quietly
// ignoring it. Runs the real server over stdio against a local stand-in API
// on 127.0.0.1; captures go to a temp directory.
import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import fs from 'fs';
import http from 'http';
import os from 'os';
import { AddressInfo } from 'net';
import path from 'path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const JOB = '0b1c2d3e-0000-4000-8000-000000000001';
let api: http.Server;
let client: Client;
let dir: string;
const urls: string[] = [];

beforeAll(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'capture-args-'));
  api = http.createServer((req, res) => {
    urls.push(req.url ?? '');
    req.resume();
    req.on('end', () => {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(req.url === '/api/core/firmware/info' ? { product_version: '26.1' } : {}));
    });
  });
  await new Promise<void>(r => api.listen(0, '127.0.0.1', r));
  const repo = process.cwd();
  const env = Object.fromEntries(Object.entries(process.env).filter(([k, v]) => !k.startsWith('OPNSENSE') && v !== undefined)) as Record<string, string>;
  const transport = new StdioClientTransport({
    command: path.join(repo, 'node_modules/.bin/tsx'), args: [path.join(repo, 'src/index.ts')],
    cwd: repo, stderr: 'ignore',
    env: { ...env, OPNSENSE_HOST: `http://127.0.0.1:${(api.address() as AddressInfo).port}`, OPNSENSE_API_KEY: 'k', OPNSENSE_API_SECRET: 's',
      BACKUP_ENABLED: 'false', IAC_ENABLED: 'false', CAPTURE_PATH: path.join(dir, 'captures') },
  });
  client = new Client({ name: 'capture-args-test', version: '0' });
  await client.connect(transport);
}, 60000);

afterAll(async () => {
  await client?.close();
  await new Promise(r => api.close(r));
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('download_packet_capture arguments', () => {
  it('refuses the old path argument with a clear message and downloads nothing', async () => {
    let text: string;
    try {
      const r = await client.callTool({ name: 'download_packet_capture', arguments: { jobId: JOB, path: path.join(dir, 'x.zip') } }) as any;
      text = r.content?.[0]?.text ?? '';
    } catch (e) {
      text = (e as Error).message;
    }
    expect(text).toMatch(/unknown argument "path".*fileName/);
    expect(urls.some(u => u.includes('/packet_capture/download/'))).toBe(false);
    expect(fs.existsSync(path.join(dir, 'x.zip'))).toBe(false);
  }, 30000);
});
