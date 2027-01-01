// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mathias Rangger

import { describe, it, expect } from '@jest/globals';
import crowdsec from '../../../src/features/crowdsec.js';
import { clampLimit } from '../../../src/resources/services/crowdsec/crowdsec.js';
import { featureHarness, type ApiReplies } from '../../helpers/feature-harness.js';

const alert = (id: number, created: string, value = 'Ip:192.0.2.1') => ({
  id, value, reason: 'crowdsecurity/ssh-bf', country: 'XX', as: 'Example AS', decisions: 'ban:1', created,
});
const alerts = [alert(1, '2026-12-01T10:00:00Z'), alert(3, '2026-12-03T10:00:00Z', 'Ip:198.51.100.7'), alert(2, '2026-12-02T10:00:00Z')];
const decisions = [
  { id: 9, source: 'crowdsec', scope_value: 'Ip:198.51.100.7', reason: 'crowdsecurity/http-probing', action: 'ban', country: 'XX', as: 'Example AS', events_count: 6, expiration: '3h59m2s', alert_id: 3 },
];
const api = (extra: ApiReplies = {}): ApiReplies => ({
  'GET /crowdsec/service/status': { status: 'running', widget: {} },
  'GET /crowdsec/version/get': 'version: v1.7.0\n',
  'GET /crowdsec/machines/search': { rows: [{ name: 'fw-1', ip_address: '192.0.2.2', version: 'v1.7.0', validated: true, created: 'x', last_seen: '2026-12-03T10:00:00Z', os: 'freebsd' }] },
  'GET /crowdsec/bouncers/search': { rows: [{ name: 'fw-bouncer', type: 'crowdsec-firewall-bouncer', version: '0.0.31', valid: true, last_seen: '2026-12-03T10:00:00Z' }] },
  'GET /crowdsec/alerts/search': { rows: alerts },
  'GET /crowdsec/decisions/search': { rows: decisions },
  ...extra,
});
const run = (extra?: ApiReplies) => featureHarness(crowdsec, { readOnly: true, api: api(extra) });

describe('get_crowdsec_status', () => {
  it('answers the state, the version and the registered machines and bouncers', async () => {
    const fw = run();
    expect(JSON.parse(await fw.text('get_crowdsec_status'))).toEqual({
      service: 'running',
      version: 'version: v1.7.0',
      machines: [{ name: 'fw-1', version: 'v1.7.0', validated: true, lastSeen: '2026-12-03T10:00:00Z', os: 'freebsd' }],
      bouncers: [{ name: 'fw-bouncer', type: 'crowdsec-firewall-bouncer', version: '0.0.31', valid: true, lastSeen: '2026-12-03T10:00:00Z' }],
    });
    expect(new Set(fw.requests.map(r => r.method))).toEqual(new Set(['GET']));
  });
  it('says so when the plugin cannot list machines or bouncers, instead of answering none', async () => {
    const fw = run({ 'GET /crowdsec/machines/search': { message: 'unable to retrieve data' }, 'GET /crowdsec/bouncers/search': { message: 'unable to retrieve data' } });
    expect(JSON.parse(await fw.text('get_crowdsec_status'))).toMatchObject({
      machines: [], bouncers: [], notes: ['machines: unable to retrieve data', 'bouncers: unable to retrieve data'],
    });
  });
  it('reads a version the plugin answers as an object', async () => {
    const fw = run({ 'GET /crowdsec/version/get': { version: 'v1.7.0' } });
    expect(JSON.parse(await fw.text('get_crowdsec_status')).version).toBe('v1.7.0');
  });
});

describe('list_crowdsec_alerts', () => {
  it('lists the newest first, with the total', async () => {
    const r = JSON.parse(await run().text('list_crowdsec_alerts'));
    expect(r).toMatchObject({ total: 3, returned: 3 });
    expect(r.items.map((a: { id: number }) => a.id)).toEqual([3, 2, 1]);
    expect(r.items[0]).toEqual({ id: 3, target: 'Ip:198.51.100.7', scenario: 'crowdsecurity/ssh-bf', country: 'XX', asName: 'Example AS', decisions: 'ban:1', created: '2026-12-03T10:00:00Z' });
  });
  it('returns no more than the limit, and still counts all', async () => {
    const r = JSON.parse(await run().text('list_crowdsec_alerts', { limit: 2 }));
    expect(r).toMatchObject({ total: 3, returned: 2 });
    expect(r.items.map((a: { id: number }) => a.id)).toEqual([3, 2]);
  });
  it('passes the search text on, as a GET', async () => {
    const fw = run();
    await fw.text('list_crowdsec_alerts', { search: '198.51.100.7' });
    expect(fw.requests[0]).toMatchObject({ method: 'GET', path: '/crowdsec/alerts/search', body: { searchPhrase: '198.51.100.7' } });
  });
  it('fails with the plugin message instead of listing nothing', async () => {
    const fw = run({ 'GET /crowdsec/alerts/search': { message: 'unable to retrieve data' } });
    expect(await fw.text('list_crowdsec_alerts')).toMatch(/CrowdSec alerts: unable to retrieve data/);
  });
});

describe('list_crowdsec_decisions', () => {
  it('lists the active decisions', async () => {
    expect(JSON.parse(await run().text('list_crowdsec_decisions'))).toEqual({
      total: 1, returned: 1,
      items: [{ id: 9, origin: 'crowdsec', target: 'Ip:198.51.100.7', scenario: 'crowdsecurity/http-probing', action: 'ban', country: 'XX', asName: 'Example AS', events: 6, expires: '3h59m2s', alertId: 3 }],
    });
  });
  it('answers an empty list when nothing is blocked', async () => {
    expect(JSON.parse(await run({ 'GET /crowdsec/decisions/search': { rows: [] } }).text('list_crowdsec_decisions'))).toEqual({ total: 0, returned: 0, items: [] });
  });
  it('fails with the plugin message instead of listing nothing', async () => {
    const fw = run({ 'GET /crowdsec/decisions/search': { message: 'unable to retrieve data' } });
    expect(await fw.text('list_crowdsec_decisions')).toMatch(/CrowdSec decisions: unable to retrieve data/);
  });
});

describe('clampLimit', () => {
  it.each([[undefined, 50], [0, 50], [-3, 50], ['x', 50], [7, 7], [7.9, 7], [9999, 500]])('%p -> %p', (input, expected) => {
    expect(clampLimit(input)).toBe(expected);
  });
});
