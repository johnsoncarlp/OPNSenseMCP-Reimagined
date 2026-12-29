// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

import { describe, it, expect } from '@jest/globals';
import { mock } from '../../helpers/mock-client.js';
import { DnsblAllowlistResource, domainPattern } from '../../../src/resources/services/dns/dnsbl-allowlist.js';

describe('DNSBL allowlist', () => {
  it('turns a domain into a domain-and-subdomains pattern', () => {
    expect(domainPattern('Example.COM.')).toBe('(.*\\.)?example\\.com$');
    expect(domainPattern('*.example.com')).toBe('(.*\\.)?example\\.com$');
    expect(() => domainPattern('not a domain')).toThrow('Not a domain name: not a domain');
  });

  const policies = { rows: [{ uuid: '5ba827f7-929b-40c1-9715-9114f9093949', description: 'default', enabled: '1', allowlists: '(.*\\.)?a\\.com$' }] };

  it('adds and removes entries, saves, and reloads the blocklists', async () => {
    const c = mock({ '/unbound/settings/search_dnsbl': policies, '/unbound/settings/set_dnsbl/': { result: 'saved' }, '/unbound/service/dnsbl': { status: 'OK' } });
    const res = await new DnsblAllowlistResource(c as any).update({ addDomains: ['b.com'], removeDomains: ['a.com'] });
    expect(res.allowlist).toEqual(['(.*\\.)?b\\.com$']);
    expect(c.calls.find(x => x[1].startsWith('/unbound/settings/set_dnsbl/'))?.[2]).toEqual({ blocklist: { allowlists: '(.*\\.)?b\\.com$' } });
    expect(c.calls.at(-1)?.[1]).toBe('/unbound/service/dnsbl');
  });

  it('sends nothing when the entry is already there, and needs a policy name when there are several', async () => {
    const c = mock({ '/unbound/settings/search_dnsbl': policies });
    expect(await new DnsblAllowlistResource(c as any).update({ addDomains: ['a.com'] })).toMatchObject({ changed: false });
    expect(c.calls.filter(x => x[0] === 'POST' && !x[1].includes('search'))).toEqual([]);
    const two = mock({ '/unbound/settings/search_dnsbl': { rows: [...policies.rows, { ...policies.rows[0], uuid: '5ba827f7-929b-40c1-9715-9114f9093950', description: 'kids' }] } });
    await expect(new DnsblAllowlistResource(two as any).update({ addDomains: ['x.com'] })).rejects.toThrow(/Several DNSBL policies/);
  });
});
