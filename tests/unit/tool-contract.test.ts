// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Basic contract for every tool the server advertises, read from a real
// server over MCP (no firewall needed: without credentials it still lists
// every tool). Cheap, and catches what breaks silently in an MCP server:
// a tool with no handler, a tool that does not declare what it changes
// (src/tools/writes.ts), a write tool that read-only mode would not hide, a
// gate for a tool that no longer exists, a required argument the schema does
// not declare.
import { describe, it, expect, beforeAll } from '@jest/globals';
import path from 'path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { TOOL_MIN_VERSIONS, TOOL_PLUGINS } from '../../src/utils/opnsense-version.js';
import { TOOL_WRITES, FIREWALL_WRITE_TOOLS } from '../../src/tools/writes.js';
import { TOOL_HANDLERS } from '../../src/tools/index.js';

const repo = process.cwd();   // npm test runs from the repo root
const handled = new Set(TOOL_HANDLERS.keys());
const writes = FIREWALL_WRITE_TOOLS;

// Names that read as changes. Such a tool may be declared anything but
// 'none' without a second look; this only catches a careless declaration.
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

  it('gates, plugins and write declarations only name real tools', () => {
    const known = new Set(tools.map(t => t.name));
    expect(Object.keys(TOOL_MIN_VERSIONS).filter(t => !known.has(t))).toEqual([]);
    expect(Object.keys(TOOL_PLUGINS).filter(t => !known.has(t))).toEqual([]);
    expect(Object.keys(TOOL_WRITES).filter(t => !known.has(t))).toEqual([]);
  });

  it('declares what every tool changes', () => {
    const valid = new Set(['firewall', 'ssh', 'local', 'none']);
    expect(tools.map(t => t.name).filter(n => !valid.has(TOOL_WRITES[n]))).toEqual([]);
  });

  it('does not declare a tool named like a change as a pure read', () => {
    expect(tools.map(t => t.name).filter(n => WRITE_NAME.test(n) && !/^(get|list|find|search)_/.test(n) && TOOL_WRITES[n] === 'none')).toEqual([]);
  });

  it('hides every write tool in read-only mode, and only those', () => {
    const all = tools.map(t => t.name);
    expect(readOnlyTools.filter(n => writes.has(n))).toEqual([]);
    expect(all.filter(n => !writes.has(n) && !readOnlyTools.includes(n))).toEqual([]);
  });

  // ssh_reload_firewall and ssh_backup_config only ever write, so read-only
  // mode can never run them (#148). The command runners also serve reads.
  it('offers the SSH command runners in read-only mode, but no SSH tool that only writes', () => {
    expect(readOnlyTools).toEqual(expect.arrayContaining(['ssh_execute', 'ssh_batch_execute']));
    expect(readOnlyTools.filter(n => ['ssh_reload_firewall', 'ssh_backup_config', 'ssh_restore_config'].includes(n))).toEqual([]);
  });

  it('hides the ssh_* tools, and only those, when SSH is not configured', () => {
    const all = tools.map(t => t.name);
    expect(all.filter(n => n.startsWith('ssh_')).length).toBeGreaterThan(0);
    expect(all.filter(n => !noSshTools.includes(n))).toEqual(all.filter(n => n.startsWith('ssh_')));
  });
});
