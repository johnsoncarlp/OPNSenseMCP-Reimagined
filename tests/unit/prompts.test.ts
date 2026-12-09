// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import fs from 'fs';
import { PROMPTS, listPrompts, getPrompt } from '../../src/prompts/index.js';

describe('prompts', () => {
  it('lists four prompts with their arguments', () => {
    expect(listPrompts().map(p => p.name)).toEqual(
      ['troubleshoot_blocked_traffic', 'safe_firewall_change', 'egress_review', 'add_allow_rule']);
  });

  it('fills in arguments and rejects missing required ones', () => {
    const p = getPrompt('troubleshoot_blocked_traffic', { source: '192.0.2.5', destination: '198.51.100.7', port: '443' })!;
    expect(p.messages[0].content.text).toContain('192.0.2.5 to 198.51.100.7 port 443');
    expect(() => getPrompt('add_allow_rule', { source: 'a' })).toThrow(/destination, port/);
    expect(getPrompt('nope')).toBeNull();
  });

  it('only mentions tools that exist', () => {
    const index = fs.readFileSync('src/index.ts', 'utf8');
    const tools = new Set([...index.matchAll(/name: '(\w+)',\n\s+description/g)].map(m => m[1]));
    const sample: Record<string, string> = { source: 's', destination: 'd', port: '1', change: 'c', interface: 'i' };
    for (const p of PROMPTS) {
      const text = p.render(sample);
      const mentioned = [...text.matchAll(/\b([a-z]+(?:_[a-z0-9]+)+)\b/g)].map(m => m[1])
        .filter(w => /^(get|list|create|update|delete|clear|nat|interface|restore|find|ping|traceroute)_/.test(w));
      expect({ prompt: p.name, unknownTools: mentioned.filter(t => !tools.has(t)) }).toEqual({ prompt: p.name, unknownTools: [] });
    }
  });
});
