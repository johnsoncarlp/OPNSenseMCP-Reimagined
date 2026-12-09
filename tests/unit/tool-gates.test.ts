// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect, jest } from '@jest/globals';
import fs from 'fs';
import {
  parseOpnsenseVersion as v,
  toolBlocker,
  filterTools,
  pluginsToProbe,
  TOOL_MIN_VERSIONS,
  TOOL_PLUGINS,
  PLUGIN_PROBES,
} from '../../src/utils/opnsense-version.js';

import { sshConfigured } from '../../src/resources/ssh/executor.js';

const tables = {
  minVersions: { rules: '24.1', kea: '24.1' },
  plugins: { rules: 'os-firewall', lb: 'os-haproxy' },
};

describe('toolBlocker with plugins', () => {
  it('hides a plugin-only tool only when the plugin is known to be absent', () => {
    expect(toolBlocker('lb', { version: v('26.7'), plugins: { 'os-haproxy': 'absent' } }, tables)).toMatch(/os-haproxy plugin/);
    expect(toolBlocker('lb', { version: v('26.7'), plugins: { 'os-haproxy': 'installed' } }, tables)).toBeNull();
    expect(toolBlocker('lb', { version: v('26.7'), plugins: { 'os-haproxy': 'unknown' } }, tables)).toBeNull();
    expect(toolBlocker('lb', { version: v('26.7'), plugins: {} }, tables)).toBeNull();
  });

  it('accepts either a new enough core or the plugin when both are listed', () => {
    expect(toolBlocker('rules', { version: v('24.1'), plugins: { 'os-firewall': 'absent' } }, tables)).toBeNull();
    expect(toolBlocker('rules', { version: v('23.7.12'), plugins: { 'os-firewall': 'installed' } }, tables)).toBeNull();
    expect(toolBlocker('rules', { version: v('23.7.12'), plugins: { 'os-firewall': 'absent' } }, tables))
      .toMatch(/24\.1 or newer, or the os-firewall plugin/);
    expect(toolBlocker('rules', { version: null, plugins: { 'os-firewall': 'absent' } }, tables)).toBeNull();
  });

  it('keeps plain version gating for tools without a plugin', () => {
    expect(toolBlocker('kea', { version: v('23.7'), plugins: {} }, tables)).toMatch(/24\.1/);
    expect(filterTools([{ name: 'kea' }, { name: 'lb' }, { name: 'other' }], { version: v('23.7'), plugins: { 'os-haproxy': 'absent' } }, tables)
      .map(t => t.name)).toEqual(['other']);
  });

  it('probes only plugins that can change a decision', () => {
    expect(pluginsToProbe(v('26.7'), tables)).toEqual(['os-haproxy']);
    expect(pluginsToProbe(v('23.7'), tables)).toEqual(['os-firewall', 'os-haproxy']);
    expect(pluginsToProbe(null, tables)).toEqual(['os-haproxy']);
  });
});

describe('gate tables', () => {
  const index = fs.readFileSync('src/index.ts', 'utf8');
  const tools = new Set([...index.matchAll(/name: '(\w+)',\n\s+description/g)].map(m => m[1]));

  it('only name tools that exist', () => {
    const unknown = [...Object.keys(TOOL_MIN_VERSIONS), ...Object.keys(TOOL_PLUGINS)].filter(t => !tools.has(t));
    expect(unknown).toEqual([]);
  });

  it('only use plugins that have a probe, and valid versions', () => {
    for (const p of Object.values(TOOL_PLUGINS)) expect(PLUGIN_PROBES[p]).toBeDefined();
    for (const m of Object.values(TOOL_MIN_VERSIONS)) expect(v(m)).not.toBeNull();
  });
});

import { flag } from '../../src/utils/flag.js';

describe('flag(): yes/no arguments as OPNsense "1"/"0"', () => {
  it.each([[true, '1'], [false, '0'], ['1', '1'], ['0', '0'], ['true', '1'], ['False', '0'], ['yes', '1'], [1, '1'], [0, '0']])(
    '%p -> %p', (v, out) => expect(flag(v, '1')).toBe(out));
  it('uses the default for missing or unknown values', () => {
    expect(flag(undefined, '1')).toBe('1');
    expect(flag('', '0')).toBe('0');
    expect(flag('maybe', '1')).toBe('1');
  });
});

describe('SSH gate', () => {
  it('hides ssh_* tools only when SSH is known to be unconfigured', () => {
    const ctx = { version: v('26.7'), plugins: {} };
    expect(toolBlocker('ssh_execute', { ...ctx, ssh: false }, tables)).toMatch(/OPNSENSE_SSH_HOST/);
    expect(toolBlocker('ssh_execute', { ...ctx, ssh: true }, tables)).toBeNull();
    expect(toolBlocker('ssh_execute', ctx, tables)).toBeNull();
    expect(toolBlocker('list_vlans', { ...ctx, ssh: false }, tables)).toBeNull();
    expect(filterTools([{ name: 'ssh_execute' }, { name: 'list_vlans' }], { ...ctx, ssh: false }, tables).map(t => t.name))
      .toEqual(['list_vlans']);
  });

  it('needs OPNSENSE_SSH_HOST and a key or password; OPNSENSE_HOST alone is not enough', () => {
    expect(sshConfigured({})).toBe(false);
    expect(sshConfigured({ OPNSENSE_HOST: 'https://192.0.2.1' })).toBe(false);
    expect(sshConfigured({ OPNSENSE_SSH_HOST: '192.0.2.1' })).toBe(false);
    expect(sshConfigured({ OPNSENSE_SSH_KEY_PATH: '/keys/fw' })).toBe(false);
    expect(sshConfigured({ OPNSENSE_SSH_HOST: '192.0.2.1', OPNSENSE_SSH_KEY_PATH: '/keys/fw' })).toBe(true);
    expect(sshConfigured({ OPNSENSE_SSH_HOST: '192.0.2.1', OPNSENSE_SSH_PASSWORD: 'x' })).toBe(true);
  });
});
