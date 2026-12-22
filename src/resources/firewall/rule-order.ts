// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// The order OPNsense evaluates filter rules in, with pf hit counters.
//
// pf runs rules top to bottom and the first "quick" match wins. OPNsense
// sorts rules by sort_order, whose first six digits are a priority group
// that outranks the per-rule sequence number:
//   000001-010000  automatic/system rules
//   200000         floating: no interface, or several interfaces/groups
//   300000-399999  exactly one interface group (300000 + the group's own sequence)
//   400000         exactly one interface
//   600000         its interfaces no longer exist; not loaded into pf (26.7)
// So a block on a group (300000) beats a pass on a member interface
// (400000) whatever their sequence numbers.
import { OPNSenseAPIClient } from '../../api/client.js';

export type RuleTier = 'automatic' | 'floating' | 'group' | 'interface' | 'not applied' | 'other';

export interface OrderedRule {
  position: number;
  tier: RuleTier;
  sequence: string;
  uuid: string;
  enabled: boolean;
  action: string;
  quick: boolean;
  interface: string;
  direction: string;
  source: string;
  destination: string;
  port: string;
  description: string;
  packets: number | null;   // since the ruleset was last loaded; null if pf has no counters for it
  states: number | null;
}

export function tierOf(sortOrder: string): RuleTier {
  const head = String(sortOrder ?? '').split('.')[0];
  const group = /^\d+$/.test(head) ? Number(head) : NaN;
  if (!Number.isFinite(group) || group < 1) return 'other';
  if (group <= 10000) return 'automatic';
  if (group === 200000) return 'floating';
  if (group >= 300000 && group < 400000) return 'group';
  if (group === 400000) return 'interface';
  if (group === 600000) return 'not applied';
  return 'other';
}

const neg = (not: unknown, v: unknown) => `${String(not) === '1' ? '!' : ''}${v ?? ''}`;

export class RuleOrderResource {
  constructor(private client: OPNSenseAPIClient) {}

  /**
   * From 25.1.5 until 26.1.1, search_rule without an `interface` returns only
   * floating and multi-interface rules. Find the stored rules it left out
   * (filter/get has them all) and fetch their interfaces one by one.
   */
  private async completeRows(rows: any[]): Promise<any[]> {
    const key = (r: any) => String(r.uuid ?? `${r.sort_order}|${r.description}`);
    const have = new Set(rows.map(key));
    let stored: Record<string, any>;
    try { stored = (await this.client.get('/firewall/filter/get'))?.filter?.rules?.rule ?? {}; } catch { return rows; }
    const missing = new Set<string>();
    for (const [uuid, r] of Object.entries<any>(stored)) {
      if (have.has(uuid)) continue;
      const ifs = r?.interface && typeof r.interface === 'object'
        ? Object.keys(r.interface).filter(k => Number(r.interface[k]?.selected) === 1)
        : String(r?.interface ?? '').split(',').filter(Boolean);
      if (ifs.length === 1) missing.add(ifs[0]);
    }
    const out = [...rows];
    for (const iface of missing) {
      const res: any = await this.client.search('/firewall/filter/search_rule', { current: 1, rowCount: -1, interface: iface });
      for (const r of res?.rows ?? []) if (!have.has(key(r))) { have.add(key(r)); out.push(r); }
    }
    return out;
  }

  async list(opts: { interface?: string; unusedOnly?: boolean; includeAutomatic?: boolean } = {}): Promise<{
    rules: OrderedRule[]; note: string;
  }> {
    const [rulesRes, statsRes]: any[] = await Promise.all([
      this.client.search('/firewall/filter/search_rule', { current: 1, rowCount: -1 }),
      this.client.get('/firewall/filter_util/rule_stats').catch(() => ({ stats: {} })),
    ]);
    const stats = statsRes?.stats ?? {};
    const rows = await this.completeRows(rulesRes?.rows ?? []);
    rows.sort((a, b) =>
      String(a.sort_order ?? '').localeCompare(String(b.sort_order ?? ''), 'en', { numeric: true }));

    let rules: OrderedRule[] = rows.map((r: any, i: number) => {
      const st = stats[r.uuid];
      return {
        position: i + 1,
        tier: tierOf(r.sort_order),
        sequence: String(r.sequence ?? ''),
        uuid: String(r.uuid),
        enabled: String(r.enabled ?? '1') === '1',
        action: String(r['%action'] ?? r.action ?? ''),
        quick: String(r.quick ?? '1') === '1',
        interface: String(r['%interface'] ?? r.interface ?? ''),
        direction: String(r['%direction'] ?? r.direction ?? ''),
        source: neg(r.source_not, r.source_net),
        destination: neg(r.destination_not, r.destination_net),
        port: String(r.destination_port ?? ''),
        description: String(r.description ?? r.descr ?? ''),
        packets: st ? Number(st.packets ?? 0) : null,
        states: st ? Number(st.states ?? 0) : null,
      };
    });

    if (!opts.includeAutomatic) rules = rules.filter(r => r.tier !== 'automatic');
    if (opts.interface) {
      const want = opts.interface.toLowerCase();
      // A rule on no interface (floating) or on a group can still apply here; keep those.
      rules = rules.filter(r => !r.interface || r.tier !== 'interface' ||
        r.interface.toLowerCase().split(',').map(s => s.trim()).includes(want));
    }
    if (opts.unusedOnly) rules = rules.filter(r => r.enabled && r.packets === 0);

    return {
      rules,
      note: 'Rules are in evaluation order: the tier (automatic, floating, group, interface) outranks the sequence ' +
        'number. Packet counters count since the ruleset was last loaded, so a 0 after a recent reload ' +
        'or reboot does not prove a rule is unused.',
    };
  }
}
