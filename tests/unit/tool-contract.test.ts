// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Basic contract for every tool the server advertises, read from a real
// server over MCP (no firewall needed: without credentials it still lists
// every tool). Cheap, and catches what breaks silently in an MCP server:
// a tool with no handler, a write tool that read-only mode would not hide,
// a gate for a tool that no longer exists, a required argument the schema
// does not declare.
import { describe, it, expect, beforeAll, afterAll } from '@jest/globals';
import fs from 'fs';
import path from 'path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { TOOL_MIN_VERSIONS, TOOL_PLUGINS } from '../../src/utils/opnsense-version.js';

const repo = process.cwd();   // npm test runs from the repo root
const index = fs.readFileSync(path.join(repo, 'src/index.ts'), 'utf8');
const writeBlock = index.slice(index.indexOf('const WRITE_TOOL_NAMES'), index.indexOf(']);', index.indexOf('const WRITE_TOOL_NAMES')));
const writes = new Set([...writeBlock.matchAll(/'(\w+)'/g)].map(m => m[1]));
const handled = new Set([...index.matchAll(/case '([a-z][a-z0-9_]*)':/g)].map(m => m[1]));

// Named like writes, but they change nothing on the firewall.
const NOT_WRITES = new Set([
  'create_backup',                                                          // downloads config to local disk
  'start_packet_capture', 'stop_packet_capture', 'delete_packet_capture',   // capture jobs in /tmp
  'macro_start_recording', 'macro_stop_recording', 'macro_delete', 'macro_import', 'macro_generate_tool', // local store
]);
const WRITE_NAME = /^(create|update|delete|set|toggle|add|remove|apply|enable|disable|block|unblock|restore|reload|clear)_|_(create|update|delete|add|apply|restore|sign|revoke|renew)(_|$)|^nat_set_mode$/;

type Tool = { name: string; description?: string; inputSchema: any };
let tools: Tool[] = [];
let readOnlyTools: string[] = [];
let noSshTools: string[] = [];

async function listTools(env: Record<string, string>): Promise<Tool[]> {
  const base = Object.fromEntries(Object.entries(process.env).filter(([k, v]) => !k.startsWith('OPNSENSE') && v !== undefined)) as Record<string, string>;
  const transport = new StdioClientTransport({
    command: path.join(repo, 'node_modules/.bin/tsx'), args: [path.join(repo, 'src/index.ts')],
    cwd: repo, stderr: 'ignore', env: { ...base, ...env },
  });
  const client = new Client({ name: 'contract-test', version: '0' });
  await client.connect(transport);
  try {
    return (await client.listTools()).tools as Tool[];
  } finally {
    await client.close();
  }
}

beforeAll(async () => {
  // SSH settings only make the ssh_* tools listed; nothing connects.
  const ssh = { OPNSENSE_SSH_HOST: '192.0.2.1', OPNSENSE_SSH_PASSWORD: 'unused' };
  tools = await listTools(ssh);
  readOnlyTools = (await listTools({ ...ssh, OPNSENSE_READ_ONLY: 'true' })).map(t => t.name);
  noSshTools = (await listTools({})).map(t => t.name);
}, 60000);

describe('tool contract', () => {
  it('lists the tools', () => {
    expect(tools.length).toBeGreaterThan(100);
  });

  it('has unique tool names', () => {
    const names = tools.map(t => t.name);
    expect(names.filter((n, i) => names.indexOf(n) !== i)).toEqual([]);
  });

  it('has a handler for every tool', () => {
    expect(tools.map(t => t.name).filter(n => !handled.has(n))).toEqual([]);
  });

  it('describes every tool', () => {
    expect(tools.filter(t => (t.description ?? '').trim().length < 10).map(t => t.name)).toEqual([]);
  });

  it('has a valid object schema whose required arguments are declared', () => {
    const bad: string[] = [];
    for (const t of tools) {
      const s = t.inputSchema;
      if (s?.type !== 'object') { bad.push(`${t.name}: schema is not an object`); continue; }
      for (const r of s.required ?? []) if (!(r in (s.properties ?? {}))) bad.push(`${t.name}.${r}`);
    }
    expect(bad).toEqual([]);
  });

  it('gates, plugins and write flags only name real tools', () => {
    const known = new Set(tools.map(t => t.name));
    expect(Object.keys(TOOL_MIN_VERSIONS).filter(t => !known.has(t))).toEqual([]);
    expect(Object.keys(TOOL_PLUGINS).filter(t => !known.has(t))).toEqual([]);
    expect([...writes].filter(t => !known.has(t))).toEqual([]);
  });

  it('flags every tool that looks like a write', () => {
    const missing = tools.map(t => t.name).filter(n => WRITE_NAME.test(n) && !/^(get|list|find|search)_/.test(n) && !writes.has(n) && !NOT_WRITES.has(n));
    expect(missing).toEqual([]);
  });

  it('hides every write tool in read-only mode, and only those', () => {
    const all = tools.map(t => t.name);
    expect(readOnlyTools.filter(n => writes.has(n))).toEqual([]);
    expect(all.filter(n => !writes.has(n) && !readOnlyTools.includes(n))).toEqual([]);
  });

  it('hides the ssh_* tools, and only those, when SSH is not configured', () => {
    const all = tools.map(t => t.name);
    expect(all.filter(n => n.startsWith('ssh_')).length).toBeGreaterThan(0);
    expect(all.filter(n => !noSshTools.includes(n))).toEqual(all.filter(n => n.startsWith('ssh_')));
  });
});
