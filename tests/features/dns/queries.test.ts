// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import dns from '../../../src/features/dns.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const now = Math.floor(Date.now() / 1000);
const q = (domain: string, action = 'Pass', age = 0) => ({ time: now - age, client: 'pc', domain, type: 'A', action, source: 'Recursion', rcode: 'NOERROR', resolve_time_ms: 5, blocklist: action === 'Block' ? 'List' : null, policy: '' });
const run = (rows: unknown[], enabled = '1') => featureHarness(dns, { readOnly: true, api: { 'POST /unbound/overview/search_queries': { rows }, 'GET /unbound/overview/is_enabled': { enabled } } });

describe('search_dns_queries', () => {
  it('filters on outcome and age, and passes the text on', async () => {
    const fw = run([q('a.example', 'Block'), q('b.example'), q('c.example', 'Block', 7200)]);
    const r = JSON.parse(await fw.text('search_dns_queries', { search: 'example', action: 'Block', hours: 1 }));
    expect(r).toMatchObject({ matched: 1, queries: [{ domain: 'a.example', blocklist: 'List', ms: 5 }] });
    // A POST read (#238): OPNsense filters by client and period only on JSON numbers.
    expect(fw.requests[0].body).toEqual({ current: 1, rowCount: -1, searchPhrase: 'example' });
  });
  it('asks for one client with the period OPNsense needs, as numbers', async () => {
    const fw = run([q('a.example')]);
    await fw.text('search_dns_queries', { client: '192.0.2.5' });
    const { client, timeStart, timeEnd } = fw.requests[0].body;
    expect(client).toBe('192.0.2.5');
    expect(timeEnd - timeStart).toBe(86400);
  });
  it('refuses a client that is not an address: OPNsense would answer for all of them', async () => {
    const fw = run([q('a.example')]);
    expect(await fw.text('search_dns_queries', { client: 'laptop' })).toMatch(/must be an IP address/);
    expect(fw.requests).toEqual([]);
  });
  it('says so when queries are not recorded', async () => {
    expect(JSON.parse(await run([], '0').text('search_dns_queries')).note).toMatch(/not recording/);
    expect(JSON.parse(await run([]).text('search_dns_queries')).note).toBeUndefined();
  });
});

describe('test_dns_blocklist', () => {
  it('tests one domain: a list would only be answered for its first (#220)', async () => {
    const fw = featureHarness(dns, { readOnly: true, api: { 'POST /unbound/diagnostics/test_blocklist': [] } });
    expect(await fw.text('test_dns_blocklist', { domain: 'a.example,b.example' })).toMatch(/one domain/);
    expect(fw.requests).toEqual([]);
  });

  const inner = { bl: 'List', category: 'Ads', uuid: 'u' };
  it.each([
    ['26.7, blocked', [{ domain: 'x.example', status: 'OK', action: 'Block', ...inner, description: 'Kids' }], { blocked: true, blocklist: 'List', category: 'Ads', policy: 'Kids' }],
    ['26.1, blocked', { status: 'OK', action: 'Block', policy: { ...inner, policy: 'Kids' } }, { blocked: true, blocklist: 'List', category: 'Ads', policy: 'Kids' }],
    ['passed', { status: 'OK', action: 'Pass' }, { blocked: false }],
    ['26.7 without a list', [], { blocked: null }],
    ['25.7 without a list', { status: 'error' }, { blocked: null }],
  ])('%s', async (_name, answer, want) => {
    const fw = featureHarness(dns, { readOnly: true, api: { 'POST /unbound/diagnostics/test_blocklist': answer } });
    expect(JSON.parse(await fw.text('test_dns_blocklist', { domain: 'x.example' }))).toMatchObject({ domain: 'x.example', ...want });
    expect(fw.requests[0].body).toEqual({ domain: 'x.example' });
  });
});

it('get_dns_stats turns the maps into lists, and says when nothing is recorded', async () => {
  const on = featureHarness(dns, { api: { 'GET /unbound/overview/totals/10': {
    total: 10, blocked: { total: 1, pcnt: '10.00' }, resolved: { total: 5, pcnt: '50.00' }, local: { total: 0, pcnt: 0 }, blocklist_size: 7, start_time: 1700000000,
    top: { 'a.example': { total: 4, pcnt: '40.00' } }, top_blocked: { 'b.example': { total: 1, pcnt: '100.00', blocklist: 'List' } },
  } } });
  expect(JSON.parse(await on.text('get_dns_stats'))).toEqual({
    since: '2023-11-14T22:13:20.000Z', total: 10, blocked: { queries: 1, percent: 10 }, resolved: { queries: 5, percent: 50 }, local: { queries: 0, percent: 0 }, blocklistSize: 7,
    topDomains: [{ domain: 'a.example', queries: 4, percent: 40 }], topBlocked: [{ domain: 'b.example', queries: 1, percent: 100, blocklist: 'List' }],
  });
  const off = featureHarness(dns, { api: { 'GET /unbound/overview/totals/10': [], 'GET /unbound/overview/is_enabled': { enabled: '0' } } });
  expect(JSON.parse(await off.text('get_dns_stats'))).toMatchObject({ total: 0, note: expect.stringMatching(/not recording/) });
});

it('reverse_lookup answers null for an address without a name', async () => {
  const fw = featureHarness(dns, { api: { 'GET /diagnostics/dns/reverse_lookup?address[]=192.0.2.1&address[]=2001%3Adb8%3A%3A1': { '192.0.2.1': 'pc.example.net', '2001:db8::1': '2001:db8::1' } } });
  expect(JSON.parse(await fw.text('reverse_lookup', { addresses: ['192.0.2.1', '2001:db8::1'] }))).toEqual({ '192.0.2.1': 'pc.example.net', '2001:db8::1': null });
  expect(await fw.text('reverse_lookup', { addresses: ['192.0.2.1', 'pc'] })).toMatch(/Not an IP address: "pc"/);
});
