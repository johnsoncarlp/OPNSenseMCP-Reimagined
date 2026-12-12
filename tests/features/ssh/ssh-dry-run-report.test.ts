// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// In dry-run mode ssh_reload_firewall and ssh_backup_config must say that
// nothing was done, not report success. The executor marks simulated
// results with `dryRun: true`; the handlers branch on it.
import { describe, it, expect, jest, beforeEach, afterEach, beforeAll, afterAll } from '@jest/globals';
import http from 'http';
import { AddressInfo } from 'net';
import path from 'path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const exec = jest.fn();
jest.unstable_mockModule('ssh2', () => ({
  Client: jest.fn().mockImplementation(() => ({ on: jest.fn(), connect: jest.fn(), exec, end: jest.fn() })),
}));

const ORIGINAL_ENV = { ...process.env };

describe('SSHExecutor dry-run results', () => {
  beforeEach(() => {
    jest.resetModules();
    // The executor starts an idle-disconnect interval; unref it so this file
    // does not keep Jest alive.
    const realSetInterval = global.setInterval;
    jest.spyOn(global, 'setInterval').mockImplementation(((fn: () => void, ms?: number) => realSetInterval(fn, ms).unref()) as any);
    process.env = { ...ORIGINAL_ENV, OPNSENSE_SSH_HOST: '192.0.2.1', OPNSENSE_SSH_PASSWORD: 'x', OPNSENSE_DRY_RUN: 'true' };
  });
  afterEach(() => { process.env = { ...ORIGINAL_ENV }; jest.restoreAllMocks(); });

  it('marks a simulated command', async () => {
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const result = await new SSHExecutor().execute('configctl filter reload');
    expect(result.dryRun).toBe(true);
  });

  it('backupConfig sends nothing and says no backup was made', async () => {
    const { SSHExecutor } = await import('../../../src/resources/ssh/executor.js');
    const result = await new SSHExecutor().backupConfig('test.xml');
    expect(result.dryRun).toBe(true);
    expect(result.stdout).toMatch(/^DRY RUN: no backup was made/);
    expect(exec).not.toHaveBeenCalled();
  });
});

// The handlers, through the real server over stdio, in dry-run mode against
// a stand-in API on 127.0.0.1. SSH is never contacted: both commands are
// simulated before any connection is opened.
describe('ssh_* handlers in dry-run mode', () => {
  let api: http.Server;
  let client: Client;

  beforeAll(async () => {
    api = http.createServer((req, res) => {
      req.resume();
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(req.url === '/api/core/firmware/info' ? { product_version: '26.1' } : {}));
    });
    await new Promise<void>(r => api.listen(0, '127.0.0.1', r));
    const repo = process.cwd();
    const env = Object.fromEntries(Object.entries(ORIGINAL_ENV).filter(([k, v]) => !k.startsWith('OPNSENSE') && v !== undefined)) as Record<string, string>;
    const transport = new StdioClientTransport({
      command: path.join(repo, 'node_modules/.bin/tsx'), args: [path.join(repo, 'src/index.ts')],
      cwd: repo, stderr: 'ignore',
      env: {
        ...env, OPNSENSE_HOST: `http://127.0.0.1:${(api.address() as AddressInfo).port}`,
        OPNSENSE_API_KEY: 'k', OPNSENSE_API_SECRET: 's', OPNSENSE_DRY_RUN: 'true',
        OPNSENSE_SSH_HOST: '127.0.0.1', OPNSENSE_SSH_PORT: '1', OPNSENSE_SSH_PASSWORD: 'x',
        BACKUP_ENABLED: 'false', IAC_ENABLED: 'false',
      },
    });
    client = new Client({ name: 'ssh-dry-run-test', version: '0' });
    await client.connect(transport);
  }, 60000);

  afterAll(async () => {
    await client?.close();
    api?.close();
  });

  const text = async (name: string, args: Record<string, unknown> = {}) =>
    ((await client.callTool({ name, arguments: args })) as { content: Array<{ text: string }> }).content[0].text;

  it('ssh_reload_firewall reports a dry run', async () => {
    const t = await text('ssh_reload_firewall');
    expect(t).toMatch(/^DRY RUN/);
    expect(t).not.toMatch(/successfully/);
  }, 30000);

  it('ssh_reload_firewall runs configctl filter reload only, no pfctl -f of a stale file (#26)', async () => {
    const t = await text('ssh_reload_firewall');
    expect(t).toMatch(/command was not executed: configctl filter reload$/m);
    expect(t).not.toMatch(/pfctl|rules\.debug/);
  }, 30000);

  it('ssh_backup_config reports a dry run', async () => {
    const t = await text('ssh_backup_config', { backupName: 'test.xml' });
    expect(t).toMatch(/^DRY RUN: no backup was made/);
    expect(t).not.toMatch(/successfully/);
  }, 30000);
});
