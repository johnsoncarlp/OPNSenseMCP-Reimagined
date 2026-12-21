// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import { OPNSenseAPIClient } from '../../../src/api/client.js';
import logs from '../../../src/features/logs.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const row = (n: number, more = {}) => ({
  timestamp: `2026-12-21T10:00:0${n}`, severity: 'Warning', process_name: 'dpinger', pid: 42, line: `line ${n}\n`, rnum: n, parser: 'x', facility: 1, ...more,
});
const firewall = (answer: unknown, more = {}) => featureHarness(logs, { api: { 'POST /diagnostics/log/core/gateways': answer }, ...more });

describe('read_log', () => {
  it('answers one text line per entry, in read-only mode too', async () => {
    const fw = firewall({ rows: [row(2), row(1, { severity: null, process_name: '', pid: null })], total_rows: 3 }, { readOnly: true });
    expect(JSON.parse(await fw.text('read_log', { log: 'gateways' }))).toEqual({
      log: 'core/gateways', returned: 2, more: true,
      lines: ['2026-12-21T10:00:02 Warning dpinger[42]: line 2', '2026-12-21T10:00:01 line 1'],
    });
    expect(fw.requests).toEqual([{ method: 'POST', path: '/diagnostics/log/core/gateways', body: { current: 1, rowCount: 100, searchPhrase: '' } }]);
  });

  it('passes the filters on: a severity includes the more severe ones', async () => {
    const fw = featureHarness(logs, { api: { 'POST /diagnostics/log/core/gateways': { rows: [row(1)], total_rows: 1 }, 'GET /diagnostics/system/system_time': { datetime: 'Mon Dec 21 11:00:00 MST 2026' } } });
    const before = Math.floor(Date.now() / 1000);
    expect(JSON.parse(await fw.text('read_log', { log: 'gateways', search: 'alarm wan', severity: 'error', hours: 2, limit: 5000 })).more).toBe(false);
    const { body } = fw.requests[0];
    expect(body).toMatchObject({ rowCount: 1000, searchPhrase: 'alarm wan', severity: ['Emergency', 'Alert', 'Critical', 'Error'] });
    expect(Math.abs(body.validFrom - (before - 7200))).toBeLessThanOrEqual(5);
  });

  it('leaves out the line older than the period, which OPNsense returns too, by the clock of the firewall', async () => {
    const rows = [row(9), row(1, { timestamp: '2026-12-21T09:30:00' }), row(2, { timestamp: '2026-12-20T10:00:00' })];
    const fw = featureHarness(logs, { allowed: /log|systemTime/, api: { 'POST /diagnostics/log/core/gateways': { rows, total_rows: 9 }, 'GET /diagnostics/system/systemTime': { datetime: 'Mon Dec 21 10:15:00 MST 2026' } } });
    expect(JSON.parse(await fw.text('read_log', { log: 'gateways', hours: 1 }))).toMatchObject({ returned: 2, more: false });
  });

  it('uses the offset when a line has one', async () => {
    const at = (h: number) => new Date(Date.now() - h * 3600_000 - 7 * 3600_000).toISOString().slice(0, 19) + '-07:00';
    const fw = featureHarness(logs, { api: { 'POST /diagnostics/log/core/gateways': { rows: [row(1, { timestamp: at(0.5) }), row(2, { timestamp: at(3) })], total_rows: 2 }, 'GET /diagnostics/system/system_time': { datetime: 'Mon Dec  7 10:15:00 UTC 2020' } } });
    expect(JSON.parse(await fw.text('read_log', { log: 'gateways', hours: 1 })).returned).toBe(1);
  });

  it("reads a plugin's log as module/name", async () => {
    const fw = featureHarness(logs, { api: { 'POST /diagnostics/log/haproxy/main': { rows: [], total_rows: 0 } } });
    expect(JSON.parse(await fw.text('read_log', { log: 'haproxy/main' }))).toMatchObject({ log: 'haproxy/main', returned: 0, note: expect.stringContaining('no log with this name') });
  });

  it.each(['system/clear/x', 'core/system/clear', '../firmware/update', 'system?x=1', 'system#', 'core/', '/system', '%2e%2e', 'a b'])(
    'refuses %j and sends nothing', async log => {
      const fw = firewall({});
      expect(await fw.text('read_log', { log })).toMatch(/is not a log name/);
      expect(fw.requests).toEqual([]);
    });
});

describe('the read-only rule for log files', () => {
  it('lets reading through, never clearing', () => {
    const allowed = (p: string) => OPNSenseAPIClient.isReadOnlyPost(p);
    expect(allowed('/diagnostics/log/core/system')).toBe(true);
    for (const p of ['/diagnostics/log/core/system/clear', '/diagnostics/log/core/system/', '/diagnostics/log/core/', '/diagnostics/log/core', '/diagnostics/log/search/system/clear']) {
      expect(`${p}: ${allowed(p)}`).toBe(`${p}: false`);
    }
  });
});
