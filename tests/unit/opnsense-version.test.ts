// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import {
  parseOpnsenseVersion,
  compareOpnsenseVersions,
  toolVersionBlocker,
  filterToolsByVersion,
} from '../../src/utils/opnsense-version.js';

describe('parseOpnsenseVersion', () => {
  it.each([
    ['26.7', 26, 7, 0],
    ['26.7.10', 26, 7, 10],
    ['26.7.10p1', 26, 7, 10],
    ['24.1.3_2', 24, 1, 3],
    ['OPNsense 26.7.10p1-amd64', 26, 7, 10],
    ['25.1-amd64', 25, 1, 0],
  ])('parses %s', (raw, major, minor, patch) => {
    expect(parseOpnsenseVersion(raw)).toMatchObject({ major, minor, patch, raw });
  });

  it.each([undefined, null, '', 'unknown', 'OPNsense'])('returns null for %s', (raw) => {
    expect(parseOpnsenseVersion(raw as any)).toBeNull();
  });
});

describe('compareOpnsenseVersions', () => {
  const v = (s: string) => parseOpnsenseVersion(s)!;
  it('orders by major, then minor, then patch', () => {
    expect(compareOpnsenseVersions(v('24.1'), v('23.7'))).toBeGreaterThan(0);
    expect(compareOpnsenseVersions(v('24.1'), v('24.7'))).toBeLessThan(0);
    expect(compareOpnsenseVersions(v('24.7.2'), v('24.7.10'))).toBeLessThan(0);
    expect(compareOpnsenseVersions(v('26.7.10p1'), v('26.7.10'))).toBe(0);
  });
});

describe('version gating', () => {
  const gates = { new_tool: '24.1', old_tool: '19.7' };
  const tools = [{ name: 'new_tool' }, { name: 'old_tool' }, { name: 'ungated' }];

  it('blocks a tool on a firewall older than its minimum', () => {
    const msg = toolVersionBlocker('new_tool', parseOpnsenseVersion('23.7.12'), gates);
    expect(msg).toContain('requires OPNsense 24.1');
    expect(msg).toContain('23.7.12');
  });

  it('allows a tool at or above its minimum', () => {
    expect(toolVersionBlocker('new_tool', parseOpnsenseVersion('24.1'), gates)).toBeNull();
    expect(toolVersionBlocker('new_tool', parseOpnsenseVersion('26.7.10p1'), gates)).toBeNull();
  });

  it('never blocks ungated tools or when the version is unknown', () => {
    expect(toolVersionBlocker('ungated', parseOpnsenseVersion('15.1'), gates)).toBeNull();
    expect(toolVersionBlocker('new_tool', null, gates)).toBeNull();
  });

  it('filters the tool list by version, keeping everything when unknown', () => {
    expect(filterToolsByVersion(tools, parseOpnsenseVersion('23.7'), gates).map(t => t.name))
      .toEqual(['old_tool', 'ungated']);
    expect(filterToolsByVersion(tools, null, gates)).toHaveLength(3);
  });
});
