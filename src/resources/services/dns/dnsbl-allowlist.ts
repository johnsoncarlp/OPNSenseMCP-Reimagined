// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Unbound DNSBL policies and their allowlists (unbound/settings/*_dnsbl,
// 25.7.8+), and reloading the blocklists (unbound/service/dnsbl).
import { OPNSenseAPIClient } from '../../../api/client.js';
import { assertApplied } from '../../apply.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** example.com -> (.*\.)?example\.com$ : the domain and all its subdomains. */
export function domainPattern(domain: string): string {
  const d = domain.trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
  if (!/^[a-z0-9.-]+$/.test(d) || !d.includes('.')) throw new Error(`Not a domain name: ${domain}`);
  return `(.*\\.)?${d.replace(/\./g, '\\.')}$`;
}

const splitList = (v: unknown) => String(v ?? '').split(',').map(s => s.trim()).filter(Boolean);

export class DnsblAllowlistResource {
  constructor(private client: OPNSenseAPIClient) {}

  async listPolicies(): Promise<any[]> {
    const res: any = await this.client.search('/unbound/settings/search_dnsbl', { current: 1, rowCount: -1 });
    return (res?.rows ?? []).map((r: any) => ({
      uuid: r.uuid, description: r.description ?? '', enabled: r.enabled === '1',
      type: r['%type'] ?? r.type, sourceNets: r.source_nets ?? '',
      allowlist: splitList(r.allowlists), blocklist: splitList(r.blocklists), wildcards: splitList(r.wildcards),
    }));
  }

  private async policy(id?: string) {
    const all = await this.listPolicies();
    if (!all.length) throw new Error('No DNSBL policies are configured.');
    if (!id) {
      if (all.length === 1) return all[0];
      throw new Error(`Several DNSBL policies exist; name one: ${all.map(p => p.description || p.uuid).join(', ')}`);
    }
    const hit = all.find(p => p.uuid === id) ?? all.find(p => String(p.description).toLowerCase() === id.toLowerCase());
    if (!hit || !UUID_RE.test(hit.uuid)) throw new Error(`No DNSBL policy "${id}".`);
    return hit;
  }

  /**
   * Add/remove allowlist entries on one policy, save, and reload the
   * blocklists. Domains become "domain and subdomains" patterns; patterns
   * are used as given (regular expressions).
   */
  async update(o: { policy?: string; addDomains?: string[]; removeDomains?: string[]; addPatterns?: string[]; removePatterns?: string[] }) {
    const p = await this.policy(o.policy);
    const add = [...(o.addDomains ?? []).map(domainPattern), ...(o.addPatterns ?? [])];
    const remove = new Set([...(o.removeDomains ?? []).map(domainPattern), ...(o.removePatterns ?? [])]);
    if (!add.length && !remove.size) throw new Error('Nothing to change: give domains or patterns to add or remove.');
    const missing = [...remove].filter(x => !p.allowlist.includes(x));
    const next = p.allowlist.filter((x: string) => !remove.has(x));
    for (const a of add) if (!next.includes(a)) next.push(a);
    const unchanged = next.length === p.allowlist.length && next.every((x: string, i: number) => x === p.allowlist[i]);
    if (unchanged) return { policy: p.description || p.uuid, changed: false, allowlist: next, notFound: missing, dryRun: false };
    const res: any = await this.client.post(`/unbound/settings/set_dnsbl/${p.uuid}`, { blocklist: { allowlists: next.join(',') } });
    if (res?.dryRun) return { policy: p.description || p.uuid, changed: true, allowlist: next, notFound: missing, dryRun: true };
    if (res?.result !== 'saved') throw new Error(`OPNsense refused the allowlist: ${JSON.stringify(res?.validations ?? res)}`);
    await this.reload();
    return { policy: p.description || p.uuid, changed: true, allowlist: next, notFound: missing, dryRun: false };
  }

  /** Rebuild the blocklists (downloads lists; takes ~30 s to take effect). */
  async reload(): Promise<void> {
    assertApplied(await this.client.post('/unbound/service/dnsbl', {}), 'The allowlist');
  }
}
