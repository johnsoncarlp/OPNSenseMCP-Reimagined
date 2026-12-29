// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Fixes from the review of 1.4.2 (#244).
import { describe, it, expect, afterEach } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { OPNSenseAPIClient } from '../../src/api/client.js';
import { StatusResource } from '../../src/resources/diagnostics/status.js';
import { loadConfigFile } from '../../src/utils/config-file.js';
import { FEATURES } from '../../src/features/index.js';
import { loadAccess } from '../../src/roles.js';

const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true }); });

describe('settings file errors', () => {
  it('say where the JSON is broken, never what is there', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-cfg-'));
    dirs.push(dir);
    const p = path.join(dir, 'c.json');
    fs.writeFileSync(p, '{\n  "OPNSENSE_API_KEY": "k",\n  "OPNSENSE_API_SECRET": SuperSecretValue123\n}');
    fs.chmodSync(p, 0o600);
    let message = '';
    try { loadConfigFile({ OPNSENSE_MCP_CONFIG: p }, 'linux'); } catch (e) { message = (e as Error).message; }
    expect(message).toMatch(/: not valid JSON( at line \d+, column \d+)?$/);
    expect(message).not.toMatch(/Super|Secret|Value|123/);
  });
});

describe('job tools in dry-run mode', () => {
  const dryRun = { post: async () => ({ result: 'dry-run', dryRun: true, message: 'Dry run' }) } as unknown as OPNSenseAPIClient;
  it.each([
    ['ping', (s: StatusResource) => s.ping('192.0.2.1')],
    ['traceroute', (s: StatusResource) => s.traceroute('192.0.2.1')],
    ['port probe', (s: StatusResource) => s.portProbe('192.0.2.1', 443)],
  ])('%s says nothing was sent, not that OPNsense refused', async (_n, run) => {
    await expect(run(new StatusResource(dryRun))).rejects.toThrow(/^Dry-run mode: .* would start a job on the firewall, so nothing was sent\.$/);
  });
});

describe('macros recorded before 1.4.2 (POST searches)', () => {
  it('recognises a recorded POST search, but not a POST read or a change', () => {
    expect(OPNSenseAPIClient.isRecordedSearchPost('/firewall/filter/search_rule')).toBe(true);
    expect(OPNSenseAPIClient.isRecordedSearchPost('/api/kea/leases4/search')).toBe(true);
    expect(OPNSenseAPIClient.isRecordedSearchPost('/ipsec/sessions/search_phase2')).toBe(false);
    expect(OPNSenseAPIClient.isRecordedSearchPost('/firewall/filter/addRule')).toBe(false);
    expect(OPNSenseAPIClient.isRecordedSearchPost('/firewall/filter/search_rule/extra')).toBe(false);
  });
  it('rates a recorded POST search as a read for roles', () => {
    const viewer = loadAccess({ OPNSENSE_ROLE: 'viewer' }, FEATURES.map(f => f.name))!;
    expect(viewer.requestRefusal('POST', '/firewall/filter/search_rule')).toBeNull();
    expect(viewer.requestRefusal('POST', '/firewall/filter/addRule')).toContain('it needs firewall-rules:change');
  });
});
