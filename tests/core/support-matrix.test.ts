// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

/**
 * The support policy and per-release matrix (README, docs/TOOLS.md) come from
 * src/utils/opnsense-version.ts and what each tool declares; these pin how they read.
 */
import { describe, it, expect } from '@jest/globals';
import {
  toolSupport as supportOf, toolVersionBlocker, parseOpnsenseVersion,
  SUPPORTED_RELEASES, SUPPORTED_BUSINESS_RELEASES, TESTED_RELEASES,
} from '../../src/utils/opnsense-version.js';
import { TOOL_GATES } from '../../src/features/index.js';

const toolSupport = (tool: string, release: string) => supportOf(tool, release, TOOL_GATES);

describe('supported releases', () => {
  it('are the four most recent community releases, oldest first', () => {
    expect(SUPPORTED_RELEASES).toHaveLength(4);
    const v = SUPPORTED_RELEASES.map(r => parseOpnsenseVersion(r)!);
    for (let i = 1; i < v.length; i++) {
      // consecutive: YY.1 -> YY.7 -> (YY+1).1
      expect(v[i].minor === 7 ? v[i].major === v[i - 1].major : v[i].major === v[i - 1].major + 1).toBe(true);
    }
  });
  it('pair each Business Edition release with the community release it is built on', () => {
    expect(SUPPORTED_BUSINESS_RELEASES).toHaveLength(SUPPORTED_RELEASES.length);
    SUPPORTED_BUSINESS_RELEASES.forEach((be, i) => {
      const b = parseOpnsenseVersion(be)!, c = parseOpnsenseVersion(SUPPORTED_RELEASES[i])!;
      expect([b.major, b.minor]).toEqual([c.major, c.minor === 1 ? 4 : 10]);
    });
  });
  it('only claims tests on supported releases', () => {
    for (const r of TESTED_RELEASES) expect(SUPPORTED_RELEASES).toContain(r);
  });
});

describe('Business Edition versions gate like their base release', () => {
  const blocked = (tool: string, v: string) => toolVersionBlocker(tool, parseOpnsenseVersion(v), TOOL_GATES.minVersions) !== null;
  it('BE 26.4 (on 26.1) lacks 26.7 tools; BE 26.10 (on 26.7) has them', () => {
    expect(blocked('create_gateway_group', '26.4.2')).toBe(true);
    expect(blocked('create_gateway_group', '26.10')).toBe(false);
  });
  it('BE 25.4 (on 25.1) lacks the 25.7.8 DNSBL tools; BE 25.10 has them', () => {
    expect(blocked('update_dnsbl_allowlist', '25.4')).toBe(true);
    expect(blocked('update_dnsbl_allowlist', '25.10.2')).toBe(false);
  });
});

describe('toolSupport', () => {
  it('API on every release for ungated and old-gated tools', () => {
    expect(SUPPORTED_RELEASES.map(r => toolSupport('list_firewall_aliases', r))).toEqual(['API', 'API', 'API', 'API']);
  });
  it('port forwards: config.xml before 26.1, read without SSH, written with it', () => {
    expect(SUPPORTED_RELEASES.map(r => toolSupport('nat_list_port_forwards', r))).toEqual(['config', 'config', 'API', 'API']);
    expect(SUPPORTED_RELEASES.map(r => toolSupport('nat_create_port_forward', r))).toEqual(['SSH', 'SSH', 'API', 'API']);
  });
  it('NAT mode: moved to the API in a 26.1 patch release', () => {
    expect(SUPPORTED_RELEASES.map(r => toolSupport('nat_set_mode', r))).toEqual(['SSH', 'SSH', 'SSH < 26.1.11', 'API']);
    expect(toolSupport('nat_get_mode', '26.1')).toBe('config < 26.1.11');
  });
  it('outbound delete: API, with SSH for GUI-made rules before 26.1', () => {
    expect(SUPPORTED_RELEASES.map(r => toolSupport('nat_delete_outbound_rule', r))).toEqual(['API+SSH', 'API+SSH', 'API', 'API']);
  });
  it('patch-level and missing APIs', () => {
    expect(toolSupport('update_dnsbl_allowlist', '25.7')).toBe('25.7.8+');
    expect(toolSupport('update_dnsbl_allowlist', '25.1')).toBe('-');
    expect(toolSupport('create_gateway_group', '26.1')).toBe('-');
  });
  it('plugins and SSH-only tools', () => {
    expect(toolSupport('haproxy_stats', '26.7')).toBe('plugin');
    expect(toolSupport('ssh_execute', '26.7')).toBe('SSH');
    expect(toolSupport('list_firewall_rules', '25.1')).toBe('API');   // core since 24.1, plugin before
  });
});
