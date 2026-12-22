// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// What Unbound answered: Reporting > Unbound DNS, and its blocklist tester.
import { isIP } from 'node:net';
import { OPNSenseAPIClient } from '../../../api/client.js';

export interface DnsQuerySearch {
  /** Text in the client, domain, blocklist or any other column. */
  search?: string;
  /** Client address. With it, `hours` of history are searched instead of the newest 1000 queries. */
  client?: string;
  hours?: number;
  action?: 'Pass' | 'Block' | 'Drop';
  limit?: number;
}

const OFF = 'Unbound is not recording queries: "Reporting > Settings > Unbound DNS reporting" is off.';

export class DnsQueryResource {
  constructor(private client: OPNSenseAPIClient) {}

  private async recording(): Promise<boolean> {
    const r: any = await this.client.get('/unbound/overview/is_enabled');
    return Number(r?.enabled) === 1;
  }

  /** Recorded queries, newest first. */
  async search(q: DnsQuerySearch): Promise<Record<string, unknown>> {
    // OPNsense ignores a client that is not an address, and answers for all of them.
    if (q.client && !isIP(q.client)) throw new Error(`client must be an IP address, not "${q.client}". To find a name, use search.`);
    const limit = Math.min(Math.max(Math.trunc(q.limit || 50), 1), 1000);
    const now = Math.floor(Date.now() / 1000);
    const hours = q.hours || 24;
    // A POST read (#238): OPNsense applies the client and period only when they arrive as JSON numbers.
    const r: any = await this.client.post('/unbound/overview/search_queries', {
      current: 1, rowCount: -1, searchPhrase: q.search ?? '',
      // OPNsense uses these three together or not at all.
      ...(q.client ? { client: q.client, timeStart: now - Math.round(hours * 3600), timeEnd: now } : {}),
    });
    const since = q.client || !q.hours ? 0 : now - q.hours * 3600;
    const rows = ((r?.rows ?? []) as any[]).filter(x => (!q.action || x.action === q.action) && Number(x.time) >= since);
    if (!rows.length && !(await this.recording())) return { matched: 0, queries: [], note: OFF };
    return {
      matched: rows.length,
      queries: rows.slice(0, limit).map(x => ({
        time: new Date(Number(x.time) * 1000).toISOString(), client: x.client, domain: x.domain, type: x.type, action: x.action,
        source: x.source, rcode: x.rcode, ms: x.resolve_time_ms,
        ...(x.blocklist ? { blocklist: x.blocklist } : {}), ...(x.policy ? { policy: x.policy } : {}),
      })),
      scope: q.client ? `the newest 500 or so queries of ${q.client} in the last ${hours} hours` : 'the newest 1000 queries of all clients',
    };
  }

  /** Would this domain be blocked, and by which list? OPNsense 25.7.8+. */
  async testBlocklist(domain: string, source?: string): Promise<Record<string, unknown>> {
    // 26.7 would test each comma-separated part; this answers for one domain.
    if (/[,\s]/.test(domain.trim())) throw new Error('domain: one domain, without commas or spaces');
    // Before 26.7 an empty source is not the same as none.
    const r: any = await this.client.post('/unbound/diagnostics/test_blocklist', { domain, ...(source ? { src: source } : {}) });
    // 26.7 answers a list with the policy merged in, older releases one entry with the policy inside.
    const hit: any = Array.isArray(r) ? r[0] : r;
    if (!hit?.action) return { domain, blocked: null, note: 'OPNsense gave no result. Usually no blocklist is loaded, so nothing is blocked.' };
    if (hit.action !== 'Block') return { domain, blocked: false };
    const policy = hit.policy && typeof hit.policy === 'object' ? { ...hit.policy, description: hit.policy.description ?? hit.policy.policy } : hit;
    return { domain, blocked: true, blocklist: policy.bl, category: policy.category || undefined, policy: policy.description || undefined };
  }

  /** Totals since recording began, with the busiest domains. */
  async stats(top = 10): Promise<Record<string, unknown>> {
    const max = Math.min(Math.max(Math.trunc(top) || 10, 1), 100);
    const r: any = await this.client.get(`/unbound/overview/totals/${max}`);
    const list = (o: any) => Object.entries((o ?? {}) as Record<string, any>).map(([domain, v]) => ({
      domain, queries: v.total, percent: Number(v.pcnt), ...(v.blocklist ? { blocklist: v.blocklist } : {}),
    }));
    const share = (o: any) => ({ queries: o?.total ?? 0, percent: Number(o?.pcnt ?? 0) });
    return {
      since: r?.start_time ? new Date(Number(r.start_time) * 1000).toISOString() : null,
      total: r?.total ?? 0, blocked: share(r?.blocked), resolved: share(r?.resolved), local: share(r?.local),
      blocklistSize: r?.blocklist_size ?? 0, topDomains: list(r?.top), topBlocked: list(r?.top_blocked),
      ...(!r?.total && !(await this.recording()) ? { note: OFF } : {}),
    };
  }

  /** Names of addresses, as the firewall's own resolver answers. */
  async reverse(addresses: string[]): Promise<Record<string, string | null>> {
    const bad = addresses.filter(a => !isIP(a));
    if (bad.length) throw new Error(`Not an IP address: ${bad.map(a => JSON.stringify(a)).join(', ')}`);
    const query = addresses.map(a => `address[]=${encodeURIComponent(a)}`).join('&');
    const r: any = await this.client.get(`/diagnostics/dns/reverse_lookup?${query}`);
    // PHP answers the address itself when there is no name.
    return Object.fromEntries(addresses.map(a => [a, r?.[a] && r[a] !== a ? String(r[a]) : null]));
  }
}
