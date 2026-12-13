// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Firewall live log and pf state table (Firewall: Log Files: Live View,
// Firewall: Diagnostics: States). Read-only.
import { OPNSenseAPIClient } from '../../api/client.js';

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
  /** Matches the device (vlan0.200) or its description (IoT), case-insensitive. */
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

export interface FirewallStatesQuery {
  /** Free-text filter (address, port, protocol), as in the GUI search box. */
  search?: string;
  /** Only states created by this rule (uuid/label from the rule list or log). */
  ruleId?: string;
  /** Max rows. Default 100. */
  limit?: number;
}

const MAX_LOG_LINES = 5000;

export class FirewallLogResource {
  constructor(private client: OPNSenseAPIClient) {}

  /**
   * Read the filter log. The endpoint takes only `limit` (it ignores filter
   * parameters), so filtering happens here, after the read. The log is a
   * small ring buffer: a busy firewall may hold only a few minutes.
   */
  async getLog(filter: FirewallLogFilter = {}): Promise<{ scanned: number; entries: FirewallLogEntry[] }> {
    const limit = Math.min(Math.max(1, Math.floor(filter.limit ?? 500)), MAX_LOG_LINES);
    const raw = await this.client.get<any[]>(`/diagnostics/firewall/log?limit=${limit}`);
    const rows = Array.isArray(raw) ? raw : [];
    const names = await this.interfaceNames();
    const entries = rows
      .map(r => FirewallLogResource.toEntry(r, names))
      .filter(e => FirewallLogResource.matches(e, filter));
    return { scanned: rows.length, entries };
  }

  /** Query the live pf state table (POST, bootgrid paging). */
  async queryStates(query: FirewallStatesQuery = {}): Promise<{ total: number; rows: any[] }> {
    const rowCount = Math.min(Math.max(1, Math.floor(query.limit ?? 100)), 5000);
    const body: Record<string, any> = { current: 1, rowCount, searchPhrase: query.search ?? '' };
    if (query.ruleId) body.ruleid = query.ruleId;
    const res = await this.client.post<any>('/diagnostics/firewall/query_states', body);
    return { total: Number(res?.total ?? 0), rows: Array.isArray(res?.rows) ? res.rows : [] };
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

  static matches(e: FirewallLogEntry, f: FirewallLogFilter): boolean {
    const ci = (a?: string) => (a ?? '').toLowerCase();
    if (f.action && e.action !== f.action) return false;
    if (f.interface) {
      const want = ci(f.interface);
      if (ci(e.interface) !== want && ci(e.interfaceName) !== want) return false;
    }
    if (f.host && e.src !== f.host && e.dst !== f.host) return false;
    if (f.src && e.src !== f.src) return false;
    if (f.dst && e.dst !== f.dst) return false;
    if (f.port && e.srcPort !== String(f.port) && e.dstPort !== String(f.port)) return false;
    if (f.rule && !ci(e.rule).includes(ci(f.rule))) return false;
    return true;
  }
}
