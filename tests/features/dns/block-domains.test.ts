// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// A stand-in for Unbound's host overrides, as OPNsense stores them: it writes
// `hostname.domain`, or only the domain without a hostname (unbound.inc).
import { describe, it, expect } from '@jest/globals';
import dns from '../../../src/features/dns.js';
import { featureHarness } from '../../helpers/feature-harness.js';

const uuid = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

function unbound(initial: any[] = [], applied: unknown = { status: 'ok' }) {
  const hosts = new Map<string, any>(initial.map((h, i) => [uuid(i + 1), { enabled: '1', server: '0.0.0.0', description: '', ...h }]));
  const option = (v: string) => ({ A: { value: 'A (IPv4 address)', selected: v === 'A' ? 1 : 0 }, MX: { value: 'MX', selected: 0 } });
  const item = (path: string, reply: (id: string) => (body: any) => unknown) =>
    Object.fromEntries(Array.from({ length: 5 }, (_, i) => [`POST ${path}/${uuid(i + 1)}`, reply(uuid(i + 1))]));
  const api = {
    'GET /unbound/settings/get': () => ({ unbound: { hosts: { host: Object.fromEntries([...hosts].map(([id, h]) => [id, { ...h, rr: option('A') }])) } } }),
    'POST /unbound/settings/addHostOverride': (b: any) => { const id = uuid(hosts.size + 1); hosts.set(id, b.host); return { result: 'saved', uuid: id }; },
    ...item('/unbound/settings/setHostOverride', id => b => {
      if (Object.values(b.host).some(v => typeof v === 'object')) return { result: 'failed', validations: { 'host.rr': 'not in list' } };
      hosts.set(id, { ...hosts.get(id), ...b.host });
      return { result: 'saved' };
    }),
    ...item('/unbound/settings/delHostOverride', id => () => ({ result: hosts.delete(id) ? 'deleted' : 'not found' })),
    'POST /unbound/service/reconfigure': applied,
  };
  const h = featureHarness(dns, { api });
  return { ...h, names: () => [...hosts.values()].filter(x => x.enabled === '1').map(x => (x.hostname ? `${x.hostname}.${x.domain}` : x.domain)),
    applies: () => h.requests.filter(r => r.path.endsWith('/reconfigure')).length };
}

describe('blocking domains', () => {
  it('blocks the domain itself, not "@.<domain>"', async () => {
    const t = unbound();
    expect(await t.text('block_domain', { domain: 'Example.com.' })).toMatch(/example\.com/i);
    await t.call('block_domain', { domain: 'ads.example.net' });
    expect(t.names()).toEqual(['example.com', 'ads.example.net']);
  });

  it('repairs an entry that 1.4.2 and earlier made, instead of adding another', async () => {
    const t = unbound([{ hostname: '@', domain: 'example.com' }]);
    await t.call('block_domain', { domain: 'example.com' });
    expect(t.names()).toEqual(['example.com']);
  });

  it('unblocks both spellings', async () => {
    const t = unbound([{ hostname: '@', domain: 'example.com' }, { hostname: '', domain: 'example.com' }, { hostname: 'www', domain: 'example.com' }]);
    await t.call('unblock_domain', { domain: 'example.com' });
    expect(t.names()).toEqual(['www.example.com']);
  });

  it('refuses what is no domain, and applies several blocks once', async () => {
    const t = unbound();
    expect(await t.text('block_domain', { domain: 'facebook.com/tr' })).toMatch(/Not a domain name/);
    expect(t.applies()).toBe(0);
    await t.call('apply_blocklist_category', { category: 'ads' });
    expect(t.names()).toContain('doubleclick.net');
    expect(t.names().some(n => n.includes('/') || n.startsWith('@'))).toBe(false);
    expect(t.applies()).toBe(1);
  });

  it('blocks and unblocks all subdomains with a wildcard, as OPNsense stores it', async () => {
    const t = unbound([{ hostname: '*', domain: 'example.net' }]);
    await t.call('block_domain', { domain: '*.Example.com' });
    expect(t.names()).toEqual(['*.example.net', '*.example.com']);
    expect(t.requests.find(r => r.path.endsWith('/addHostOverride'))?.body.host).toMatchObject({ hostname: '*', domain: 'example.com' });
    await t.call('block_domain', { domain: '*.zip' });
    expect(t.names()).toContain('*.zip');
    await t.call('unblock_domain', { domain: '*.zip' });
    await expect(t.call('unblock_domain', { domain: 'example.net' })).rejects.toThrow(/not found in blocklist/);
    expect(t.names()).toHaveLength(2);
    await t.call('unblock_domain', { domain: '*.example.net' });
    expect(t.names()).toEqual(['*.example.com']);
    for (const domain of ['*', 'com', '*.', 'a.*.example.com', '**.example.com']) expect(await t.text('block_domain', { domain })).toMatch(/Not a domain name/);
  });

  it('applies again when an earlier attempt was saved but not applied', async () => {
    let works = false;
    const t = unbound([], () => ({ status: works ? 'ok' : 'failed' }));
    expect(await t.text('block_domain', { domain: 'example.com' })).toMatch(/did not apply/);
    works = true;
    expect(await t.text('block_domain', { domain: 'example.com' })).toMatch(/Successfully/);
    expect(t.applies()).toBe(2);
    expect(t.names()).toEqual(['example.com']);
  });

  it('a name given twice becomes one entry', async () => {
    const t = unbound();
    await t.call('block_multiple_domains', { domains: ['example.com', 'EXAMPLE.com.'] });
    expect(t.names()).toEqual(['example.com']);
  });

  it('toggles a block, and nothing else', async () => {
    const t = unbound([{ hostname: '', domain: 'example.com' }, { hostname: 'nas', domain: 'example.net', server: '192.0.2.9' }]);
    await t.call('toggle_blocklist_entry', { uuid: uuid(1) });
    expect(t.names()).toEqual(['nas.example.net']);
    expect(await t.text('toggle_blocklist_entry', { uuid: uuid(2) })).toMatch(/no blocked domain/);
    expect(t.names()).toEqual(['nas.example.net']);
  });

  it('says when a block is saved but not applied', async () => {
    const t = unbound([], { status: 'failed', status_msg: 'Service "unbound" failed to start.' });
    expect(await t.text('block_domain', { domain: 'example.com' })).toMatch(/saved, but OPNsense did not apply it: Service "unbound"/);
  });
});
