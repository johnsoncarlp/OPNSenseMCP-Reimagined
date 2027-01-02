// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mathias Rangger

import { describe, it, expect } from '@jest/globals';
import ddns from '../../../src/features/ddns.js';
import { featureHarness } from '../../helpers/feature-harness.js';

// What the plugin lists: every field of an account, the password and user name included.
const account = (over: Record<string, unknown> = {}) => ({
  uuid: 'a1', enabled: '1', service: 'cloudflare', '%protocol': '', server: '', username: 'user@example.net',
  password: 'hunter2-secret', '%password': '', resourceId: 'res-1', hostnames: 'home.example.net, vpn.example.net',
  wildcard: '0', zone: 'example.net', checkip: 'web_ipify-ipv4', dynipv6host: '', checkip_timeout: '10', force_ssl: '1', ttl: '1',
  interface: 'wan', '%interface': 'WAN', description: 'Home', current_ip: '192.0.2.44', current_mtime: 'Thu Dec 3 10:00:00 2026',
  ...over,
});
const run = (rows: unknown[]) => featureHarness(ddns, { readOnly: true, api: { 'GET /dyndns/accounts/searchItem': { rows } } });

describe('list_ddns_accounts', () => {
  it('lists the accounts with their addresses', async () => {
    const fw = run([account(), account({ uuid: 'a2', enabled: '0', service: 'custom', interface: '', '%interface': '', hostnames: '', current_ip: '', current_mtime: '' })]);
    expect(JSON.parse(await fw.text('list_ddns_accounts'))).toEqual([
      { uuid: 'a1', enabled: true, service: 'cloudflare', description: 'Home', hostnames: ['home.example.net', 'vpn.example.net'], interface: 'WAN', currentIp: '192.0.2.44', updated: 'Thu Dec 3 10:00:00 2026' },
      { uuid: 'a2', enabled: false, service: 'custom', description: 'Home', hostnames: [], interface: '', currentIp: '', updated: '' },
    ]);
    expect(fw.requests).toHaveLength(1);
    expect(fw.requests[0].method).toBe('GET');
  });
  it('never passes on the password, the user name or the resource id', async () => {
    const text = await run([account()]).text('list_ddns_accounts');
    for (const secret of ['hunter2-secret', 'user@example.net', 'res-1', 'password', 'username']) expect(text).not.toContain(secret);
  });
  it('passes the search text on', async () => {
    const fw = run([account()]);
    await fw.text('list_ddns_accounts', { search: 'vpn' });
    expect(fw.requests[0].body).toMatchObject({ searchPhrase: 'vpn' });
  });
  it('answers an empty list for no accounts, or an answer without rows', async () => {
    expect(JSON.parse(await run([]).text('list_ddns_accounts'))).toEqual([]);
    const fw = featureHarness(ddns, { readOnly: true, api: { 'GET /dyndns/accounts/searchItem': {} } });
    expect(JSON.parse(await fw.text('list_ddns_accounts'))).toEqual([]);
  });
});
