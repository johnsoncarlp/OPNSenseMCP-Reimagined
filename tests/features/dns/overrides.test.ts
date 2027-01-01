// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mathias Rangger

import { describe, it, expect } from '@jest/globals';
import dns from '../../../src/features/dns.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const hosts = [
  { uuid: 'h1', enabled: '1', hostname: 'nas', domain: 'home.example', rr: 'A', server: '192.0.2.10', mxprio: '', mx: '', description: 'Storage',
    _children: [{ uuid: 'a1', hostname: 'files', domain: '', isAlias: true }, { uuid: 'a2', hostname: 'backup', domain: 'lab.example', isAlias: true }] },
  { uuid: 'h2', enabled: '0', hostname: '', domain: 'home.example', rr: 'MX', server: '', mxprio: '10', mx: 'mail.home.example', description: '' },
];
const forwards = [
  { uuid: 'f1', enabled: '1', type: 'forward', domain: 'corp.example', server: '198.51.100.53', port: '53', verify: '', description: 'Office' },
  { uuid: 'f2', enabled: '0', type: 'forward', domain: '', server: '203.0.113.1', port: '', verify: '', description: '' },
];
const run = () => featureHarness(dns, {
  readOnly: true,
  api: {
    'GET /unbound/settings/searchHostOverride': { rows: hosts },
    'GET /unbound/settings/searchForward': { rows: forwards },
  },
});

describe('list_dns_host_overrides', () => {
  it('lists the overrides with the value of their record type', async () => {
    const fw = run();
    expect(JSON.parse(await fw.text('list_dns_host_overrides'))).toEqual([
      { uuid: 'h1', enabled: true, hostname: 'nas', domain: 'home.example', type: 'A', value: '192.0.2.10', aliases: ['files.home.example', 'backup.lab.example'], description: 'Storage' },
      { uuid: 'h2', enabled: false, hostname: '', domain: 'home.example', type: 'MX', value: 'mail.home.example', priority: '10', description: '' },
    ]);
    expect(fw.requests).toHaveLength(1);
    expect(fw.requests[0].method).toBe('GET');
  });
  it('filters on the text, and sends only a read', async () => {
    const fw = run();
    const found = JSON.parse(await fw.text('list_dns_host_overrides', { search: 'Storage' }));
    expect(found.map((r: { uuid: string }) => r.uuid)).toEqual(['h1']);
    expect(fw.requests[0].body).toMatchObject({ searchPhrase: 'Storage' });
  });
  it('answers an empty list when the firewall has no overrides', async () => {
    const fw = featureHarness(dns, { readOnly: true, api: { 'GET /unbound/settings/searchHostOverride': { rows: [] } } });
    expect(JSON.parse(await fw.text('list_dns_host_overrides'))).toEqual([]);
  });
});

describe('list_dns_forwards', () => {
  it('lists the forwards, an empty domain meaning all queries', async () => {
    expect(JSON.parse(await run().text('list_dns_forwards'))).toEqual([
      { uuid: 'f1', enabled: true, domain: 'corp.example', server: '198.51.100.53', port: '53', verify: '', description: 'Office' },
      { uuid: 'f2', enabled: false, domain: '', server: '203.0.113.1', port: '', verify: '', description: '' },
    ]);
  });
  it('filters on the text', async () => {
    const found = JSON.parse(await run().text('list_dns_forwards', { search: 'corp' }));
    expect(found.map((r: { uuid: string }) => r.uuid)).toEqual(['f1']);
  });
  it('answers an empty list for an answer without rows', async () => {
    const fw = featureHarness(dns, { readOnly: true, api: { 'GET /unbound/settings/searchForward': {} } });
    expect(JSON.parse(await fw.text('list_dns_forwards'))).toEqual([]);
  });
});
