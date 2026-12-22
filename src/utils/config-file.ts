// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * Settings from a file outside the MCP client's config (#239), so the API
 * keys need not sit in .mcp.json or claude_desktop_config.json.
 * OPNSENSE_MCP_CONFIG names a JSON object of OPNSENSE_* settings. A setting
 * that is already in the environment wins, so existing configs keep working.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const KEY = /^OPNSENSE_[A-Z0-9_]+$/;

/** Loads the file into `env`; returns the names of the settings it supplied. Throws on any problem. */
export function loadConfigFile(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): string[] {
  const named = env.OPNSENSE_MCP_CONFIG;
  if (!named) return [];
  const file = named.startsWith('~/') ? path.join(os.homedir(), named.slice(2)) : named;
  const where = `OPNSENSE_MCP_CONFIG (${file})`;
  let stat: fs.Stats;
  try {
    stat = fs.statSync(file);
  } catch {
    throw new Error(`${where}: no such file`);
  }
  if (!stat.isFile()) throw new Error(`${where}: not a file`);
  // It holds API keys: like SSH, refuse a file others may read or change.
  if (platform !== 'win32' && (stat.mode & 0o077)) {
    throw new Error(`${where}: group or others may read or change it (mode ${(stat.mode & 0o777).toString(8)}). Run chmod 600 on it.`);
  }
  let data: unknown;
  const text = fs.readFileSync(file, 'utf8');
  try {
    data = JSON.parse(text);
  } catch (e) {
    // Node quotes the text around the error, which can be a secret: give only where it is.
    const at = /position (\d+)/.exec((e as Error).message);
    let where_ = '';
    if (at) {
      const before = text.slice(0, Number(at[1])).split('\n');
      where_ = ` at line ${before.length}, column ${before[before.length - 1].length + 1}`;
    }
    throw new Error(`${where}: not valid JSON${where_}`);
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error(`${where}: must be a JSON object of OPNSENSE_* settings`);
  const supplied: string[] = [];
  for (const [key, value] of Object.entries(data as Record<string, unknown>)) {
    if (!KEY.test(key) || key === 'OPNSENSE_MCP_CONFIG') throw new Error(`${where}: "${key}" is not an OPNSENSE_* setting`);
    if (!['string', 'number', 'boolean'].includes(typeof value)) throw new Error(`${where}: ${key} must be a string, number or boolean`);
    if (env[key] === undefined) {
      env[key] = String(value);
      supplied.push(key);
    }
  }
  return supplied;
}
