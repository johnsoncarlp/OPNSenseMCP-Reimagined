// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Settings from a file named by OPNSENSE_MCP_CONFIG (#239).
import { describe, it, expect, afterEach } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { loadConfigFile } from '../../src/utils/config-file.js';

const dirs: string[] = [];
function file(content: unknown, mode = 0o600): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-cfg-'));
  dirs.push(dir);
  const p = path.join(dir, 'opnsense-mcp.json');
  fs.writeFileSync(p, typeof content === 'string' ? content : JSON.stringify(content));
  fs.chmodSync(p, mode);
  return p;
}
afterEach(() => { for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true }); });

describe('OPNSENSE_MCP_CONFIG', () => {
  it('does nothing without it', () => {
    const env: NodeJS.ProcessEnv = { OPNSENSE_API_KEY: 'k' };
    expect(loadConfigFile(env)).toEqual([]);
    expect(env).toEqual({ OPNSENSE_API_KEY: 'k' });
  });

  it('fills in settings the environment lacks, and the environment wins', () => {
    const env: NodeJS.ProcessEnv = {
      OPNSENSE_MCP_CONFIG: file({ OPNSENSE_HOST: 'https://192.0.2.1', OPNSENSE_API_KEY: 'from-file', OPNSENSE_API_SECRET: 's', OPNSENSE_READ_ONLY: true, OPNSENSE_SSH_PORT: 2222 }),
      OPNSENSE_API_KEY: 'from-env',
    };
    expect(loadConfigFile(env, 'linux').sort()).toEqual(['OPNSENSE_API_SECRET', 'OPNSENSE_HOST', 'OPNSENSE_READ_ONLY', 'OPNSENSE_SSH_PORT']);
    expect(env).toMatchObject({ OPNSENSE_API_KEY: 'from-env', OPNSENSE_API_SECRET: 's', OPNSENSE_READ_ONLY: 'true', OPNSENSE_SSH_PORT: '2222' });
  });

  it('refuses a file that group or others may read or change, except on Windows', () => {
    const p = file({ OPNSENSE_API_KEY: 'k' }, 0o640);
    expect(() => loadConfigFile({ OPNSENSE_MCP_CONFIG: p }, 'linux')).toThrow(/mode 640.*chmod 600/);
    expect(() => loadConfigFile({ OPNSENSE_MCP_CONFIG: file({ OPNSENSE_API_KEY: 'k' }, 0o602) }, 'darwin')).toThrow(/chmod 600/);
    expect(loadConfigFile({ OPNSENSE_MCP_CONFIG: p }, 'win32')).toEqual(['OPNSENSE_API_KEY']);
  });

  it.each([
    [{ PATH: '/tmp' }, /"PATH" is not an OPNSENSE_\* setting/],
    [{ OPNSENSE_MCP_CONFIG: '/other' }, /"OPNSENSE_MCP_CONFIG" is not/],
    [{ OPNSENSE_API_KEY: { nested: 1 } }, /OPNSENSE_API_KEY must be a string/],
    [['OPNSENSE_API_KEY'], /must be a JSON object/],
    ['{ not json', /not valid JSON/],
  ])('refuses %j', (content, message) => {
    expect(() => loadConfigFile({ OPNSENSE_MCP_CONFIG: file(content) }, 'linux')).toThrow(message);
  });

  it('names a missing file, and never a value from the file', () => {
    expect(() => loadConfigFile({ OPNSENSE_MCP_CONFIG: '/nonexistent/opnsense-mcp.json' })).toThrow(/no such file/);
    let message = '';
    try { loadConfigFile({ OPNSENSE_MCP_CONFIG: file({ OPNSENSE_API_SECRET: 'supersecret', bad: 1 }) }, 'linux'); } catch (e) { message = (e as Error).message; }
    expect(message).toContain('bad');
    expect(message).not.toContain('supersecret');
  });

  it('stops the server before it starts when the file is bad', async () => {
    const { spawnSync } = await import('child_process');
    const p = file({ OPNSENSE_API_KEY: 'k' }, 0o644);
    const r = spawnSync(path.join(process.cwd(), 'node_modules/.bin/tsx'), [path.join(process.cwd(), 'src/index.ts')],
      { env: { PATH: process.env.PATH, OPNSENSE_MCP_CONFIG: p }, encoding: 'utf8', timeout: 30000, input: '' });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/OPNSENSE_MCP_CONFIG .*chmod 600/);
  }, 40000);
});
