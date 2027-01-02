// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mathias Rangger

import { describe, it, expect } from '@jest/globals';
import dhcp from '../../../src/features/dhcp.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const v4 = { uuid: 'r1', interface: 'lan', '%interface': 'LAN', set_tag: '', start_addr: '192.0.2.100', end_addr: '192.0.2.199', subnet_mask: '', constructor: '', mode: '', prefix_len: '', lease_time: '86400', domain_type: 'range', domain: 'lan.example', nosync: '0', description: 'Clients' };
const v6 = { uuid: 'r2', interface: 'opt1', '%interface': '', set_tag: 'iot', start_addr: '2001:db8::', end_addr: '', subnet_mask: '', constructor: 'opt1', mode: 'slaac', prefix_len: '64', lease_time: '', domain_type: 'range', domain: '', nosync: '0', description: '' };
const run = (rows: unknown[]) => featureHarness(dhcp, { readOnly: true, api: { 'GET /dnsmasq/settings/searchRange': { rows } } });

describe('list_dnsmasq_ranges', () => {
  it('lists the ranges and leaves out the fields that are not set', async () => {
    const fw = run([v4, v6]);
    expect(JSON.parse(await fw.text('list_dnsmasq_ranges'))).toEqual([
      { uuid: 'r1', interface: 'LAN', start: '192.0.2.100', end: '192.0.2.199', leaseTime: '86400', domain: 'lan.example', description: 'Clients' },
      { uuid: 'r2', interface: 'opt1', start: '2001:db8::', end: '', mode: 'slaac', prefixLength: '64', tag: 'iot', description: '' },
    ]);
    expect(fw.requests).toHaveLength(1);
    expect(fw.requests[0].method).toBe('GET');
  });
  it('passes the search text on', async () => {
    const fw = run([v4]);
    await fw.text('list_dnsmasq_ranges', { search: 'lan' });
    expect(fw.requests[0].body).toMatchObject({ searchPhrase: 'lan' });
  });
  it('answers an empty list for no ranges, or an answer without rows', async () => {
    expect(JSON.parse(await run([]).text('list_dnsmasq_ranges'))).toEqual([]);
    const fw = featureHarness(dhcp, { readOnly: true, api: { 'GET /dnsmasq/settings/searchRange': {} } });
    expect(JSON.parse(await fw.text('list_dnsmasq_ranges'))).toEqual([]);
  });
});
