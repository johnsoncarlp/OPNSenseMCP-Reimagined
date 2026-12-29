// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Firewall live log and pf state table (Firewall: Log Files: Live View,
// Firewall: Diagnostics: States). Read-only.
import { isIP } from 'node:net';
import { OPNSenseAPIClient } from '../../api/client.js';
import { addressMatcher } from '../../utils/address.js';
import { onInterface } from '../network/interface-names.js';

/** One filter-log line, trimmed to the fields useful for "why was this blocked?". */
export interface FirewallLogEntry {
  timestamp: string;
  action: string;          // pass | block | reject
  interface: string;       // device, e.g. vlan0.200
  interfaceName?: string;  // its description, e.g. IoT (when resolvable)
  direction: string;       // in | out
  protocol: string;        // tcp | udp | icmp ...
  ipVersion: string;
  src: string;
  srcPort?: string;
  dst: string;
  dstPort?: string;
  rule: string;            // label = the matching rule's description
  ruleId?: string;         // rid = the matching rule's uuid/hash
  reason?: string;
}

export interface FirewallLogFilter {
  /** Lines to read from the end of the log (newest first). Default 500, max 5000. */
  limit?: number;
  action?: 'pass' | 'block' | 'reject';
  /** Device (vlan0.200), description (IoT) or identifier (opt3), case-insensitive. */
  interface?: string;
  /** Matches src or dst exactly. */
  host?: string;
  src?: string;
  dst?: string;
  /** Matches srcport or dstport. */
  port?: string;
  /** Case-insensitive substring of the matching rule's description. */
  rule?: string;
}

/** What list_firewall_states can filter and count on. */
export interface FirewallStatesQuery {
  /** Free text (address, port, protocol), as in the GUI's search box. */
  search?: string;
  /** Only states created by this rule (uuid/label from the rule list or log). */
  ruleId?: string;
  /** Address or CIDR of the source, the destination, or either side. Never the NAT address. */
  src?: string;
  dst?: string;
  host?: string;
  /** Port on either side. */
  port?: number;
  proto?: string;
  direction?: 'in' | 'out';
  /** States to return. Default 50, max 1000. */
  limit?: number;
  /** OPNsense's own rows instead of one line per state. */
  verbose?: boolean;
  /** Return only how many states there are per value of this. */
  countBy?: StateCountKey;
}

export const STATE_COUNT_KEYS = ['source', 'destination', 'destination_port', 'interface', 'protocol', 'rule', 'route_to'] as const;
export type StateCountKey = (typeof STATE_COUNT_KEYS)[number];

export interface FirewallStatesResult {
  /** States read from the firewall, after its own search. */
  scanned: number;
  matched: number;
  returned?: number;
  /** True: there are more states than were scanned or returned. */
  truncated: boolean;
  states?: unknown[];
  counts?: Record<string, number>;
}

const MAX_LOG_LINES = 5000;
const STATE_FIRST = 10_000;
const STATE_SCAN_MAX = 50_000;

/** The rows of a state query. When reading the table failed, OPNsense answers no rows on page 0; page 1 without rows is a real "none". */
function stateRows(res: any): any[] {
  if (!Array.isArray(res?.rows) || (res.current !== undefined && Number(res.current) === 0)) throw new Error('OPNsense could not read the state table');
  return res.rows;
}

export class FirewallLogResource {
  constructor(private client: OPNSenseAPIClient) {}

  /**
   * Read the filter log. The endpoint takes only `limit` (it ignores filter
   * parameters), so filtering happens here, after the read. The log is a
   * small ring buffer: a busy firewall may hold only a few minutes.
   */
  async getLog(filter: FirewallLogFilter = {}): Promise<{ scanned: number; entries: FirewallLogEntry[]; note?: string }> {
    const limit = Math.min(Math.max(1, Math.floor(filter.limit ?? 500)), MAX_LOG_LINES);
    const raw = await this.client.get<any[]>(`/diagnostics/firewall/log?limit=${limit}`);
    const rows = Array.isArray(raw) ? raw : [];
    const names = await this.interfaceNames();
    const all = rows.map(r => FirewallLogResource.toEntry(r, names));
    const { interface: wanted, ...others } = filter;
    const here = wanted ? await onInterface(this.client, wanted, all, e => ({ device: e.interface, description: e.interfaceName }), 'log lines') : () => true;
    const entries = all.filter(e => here(e) && FirewallLogResource.matches(e, others));
    if (entries.length || !all.length) return { scanned: rows.length, entries };
    // Without this, "none" reads as "nothing was blocked".
    return { scanned: rows.length, entries, note: `No match in the last ${all.length} log lines, from ${all.at(-1)!.timestamp} to ${all[0].timestamp}.` +
      (all.length < limit ? ' The log holds nothing older.' : ` Older lines were not read${limit < MAX_LOG_LINES ? `: raise limit (max ${MAX_LOG_LINES})` : ''}.`) };
  }

  /**
   * The live pf state table. The filters run here: OPNsense
   * only searches by text, and before 26.1.3 a search without an address finds
   * nothing and one for an IPv6 address loses its colons. The first rows are enough once `limit`
   * states match, unless they are being counted.
   */
  async queryStates(q: FirewallStatesQuery = {}): Promise<FirewallStatesResult> {
    const limit = Math.min(Math.max(Math.trunc(q.limit || 50), 1), 1000);
    const matches = FirewallLogResource.stateFilter(q);
    // A single IPv4 address narrows the search on the firewall, on every release.
    const searchPhrase = [q.src, q.dst, q.host].filter(a => a && isIP(a) === 4).join(' ');
    // Every request makes OPNsense list the state table anew, and states come and
    // go between two of them. So never page: when the first rows are not enough,
    // read again from the start in one larger request, and use only that answer.
    const read = async (rowCount: number) => {
      const res = await this.client.post<any>('/diagnostics/firewall/query_states', {
        current: 1, rowCount, searchPhrase, ...(q.ruleId ? { ruleid: q.ruleId } : {}),
      });
      const rows = stateRows(res);
      return { scanned: rows.length, total: Number(res?.total ?? 0), matched: rows.filter(matches) };
    };
    let result = await read(STATE_FIRST);
    if (result.scanned < result.total && (q.countBy || result.matched.length <= limit)) result = await read(STATE_SCAN_MAX);
    const { scanned, total, matched } = result;
    const partial = scanned < total;
    if (q.countBy) {
      const counts = new Map<string, number>();
      for (const r of matched) {
        const key = FirewallLogResource.countKey(r, q.countBy);
        counts.set(key, (counts.get(key) ?? 0) + 1);
      }
      const top = [...counts].sort((a, b) => b[1] - a[1]);
      return { scanned, matched: matched.length, truncated: partial || top.length > limit, counts: Object.fromEntries(top.slice(0, limit)) };
    }
    const states = matched.slice(0, limit);
    return {
      scanned, matched: matched.length, returned: states.length, truncated: partial || matched.length > limit,
      states: q.verbose ? states : states.map(FirewallLogResource.stateLine),
    };
  }

  /** The ids (`id/creator`) of all states on an address or network and/or of one rule. */
  async stateIds(q: { host?: string; ruleId?: string }): Promise<{ ids: string[]; truncated: boolean }> {
    const matches = FirewallLogResource.stateFilter({ host: q.host });
    const rule = q.ruleId?.trim().toLowerCase();
    const res = await this.client.post<any>('/diagnostics/firewall/query_states', {
      current: 1, rowCount: STATE_SCAN_MAX, searchPhrase: q.host && isIP(q.host) === 4 ? q.host : '', ...(rule ? { ruleid: rule } : {}),
    });
    const rows = stateRows(res);
    const ids = rows.filter(r => matches(r) && (!rule || String(r.label).toLowerCase() === rule))
      .map(r => String(r.id ?? '')).filter(id => /^[0-9a-f]+\/[0-9a-f]+$/i.test(id));
    return { ids: [...new Set(ids)], truncated: rows.length < Number(res?.total ?? 0) };
  }

  private static countKey(r: any, by: StateCountKey): string {
    switch (by) {
      case 'source': return String(r.src_addr);
      case 'destination': return String(r.dst_addr);
      case 'destination_port': return `${r.proto}/${r.dst_port}`;
      case 'interface': return String(r.interface || r.iface);
      case 'protocol': return String(r.proto);
      case 'rule': return String(r.descr || r.label || 'none');
      case 'route_to': return String(r['route-to'] ?? 'none');
    }
  }

  private static stateFilter(q: FirewallStatesQuery): (r: any) => boolean {
    const src = q.src ? addressMatcher(q.src, 'src') : null;
    const dst = q.dst ? addressMatcher(q.dst, 'dst') : null;
    const host = q.host ? addressMatcher(q.host, 'host') : null;
    const port = q.port === undefined || (q.port as unknown) === '' ? null : String(q.port);
    const proto = q.proto?.toLowerCase();
    // Every word must be in the row: an address or network as such, other text in any column.
    const words = (q.search ?? '').toLowerCase().split(/\s+/).filter(Boolean).map(word => {
      const address = isIP(word.split('/')[0]) ? addressMatcher(word, 'search') : null;
      return (r: any) => (address
        ? [r.src_addr, r.dst_addr, r.nat_addr, r.gateway].some(a => a && address(a))
        : Object.values(r).some(v => String(v).toLowerCase().includes(word)));
    });
    return r => words.every(w => w(r)) && (!src || src(r.src_addr)) && (!dst || dst(r.dst_addr))
      && (!host || host(r.src_addr) || host(r.dst_addr))
      && (!port || String(r.src_port) === port || String(r.dst_port) === port)
      && (!proto || String(r.proto).toLowerCase() === proto)
      && (!q.direction || r.direction === q.direction);
  }

  /** `tcp in LAN 192.0.2.4:34162 -> 198.51.100.7:443 ESTABLISHED:ESTABLISHED age 00:09:59 ...` */
  private static stateLine(r: any): string {
    const at = (addr: unknown, port: unknown) => {
      const a = String(addr);
      return !port || port === '0' ? a : `${a.includes(':') ? `[${a}]` : a}:${port}`;
    };
    const pair = (v: unknown) => (Array.isArray(v) ? v.join('/') : '?');
    const extra = ['route-to', 'reply-to', 'dup-to', 'gateway'].filter(k => r[k]).map(k => `${k} ${r[k]}`);
    return [
      r.proto, r.direction, r.interface || r.iface, at(r.src_addr, r.src_port), '->', at(r.dst_addr, r.dst_port), r.state,
      `age ${r.age ?? '?'}`, `pkts ${pair(r.pkts)}`, `bytes ${pair(r.bytes)}`,
      ...(r.nat_addr ? [`nat ${at(r.nat_addr, r.nat_port)}`] : []), ...extra,
      `rule "${r.descr || r.label || ''}"`,
    ].join(' ');
  }

  private async interfaceNames(): Promise<Record<string, string>> {
    try {
      const names = await this.client.getEitherSpelling<Record<string, string>>(
        '/diagnostics/interface/get_interface_names', '/diagnostics/interface/getInterfaceNames');
      return names && typeof names === 'object' ? names : {};
    } catch {
      return {}; // cosmetic only; entries keep the device name
    }
  }

  static toEntry(r: any, names: Record<string, string> = {}): FirewallLogEntry {
    return {
      timestamp: r.__timestamp__ ?? '',
      action: r.action ?? '',
      interface: r.interface ?? '',
      interfaceName: names[r.interface] || undefined,
      direction: r.dir ?? '',
      protocol: r.protoname ?? '',
      ipVersion: r.ipversion ?? '',
      src: r.src ?? '',
      srcPort: r.srcport || undefined,
      dst: r.dst ?? '',
      dstPort: r.dstport || undefined,
      rule: r.label ?? '',
      ruleId: r.rid || undefined,
      reason: r.reason || undefined,
    };
  }

  static matches(e: FirewallLogEntry, f: Omit<FirewallLogFilter, 'interface'>): boolean {
    const ci = (a?: string) => (a ?? '').toLowerCase();
    if (f.action && e.action !== f.action) return false;
    if (f.host && e.src !== f.host && e.dst !== f.host) return false;
    if (f.src && e.src !== f.src) return false;
    if (f.dst && e.dst !== f.dst) return false;
    if (f.port && e.srcPort !== String(f.port) && e.dstPort !== String(f.port)) return false;
    if (f.rule && !ci(e.rule).includes(ci(f.rule))) return false;
    return true;
  }
}
