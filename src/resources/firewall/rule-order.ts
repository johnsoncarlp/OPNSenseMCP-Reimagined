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
//   500000         automatic rules of IPsec
//   600000         its interfaces no longer exist; not loaded into pf (26.7)
// So a block on a group (300000) beats a pass on a member interface
// (400000) whatever their sequence numbers.
import { OPNSenseAPIClient } from '../../api/client.js';
import { choose } from './rule.js';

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

/** pf's counters by rule uuid, or why there are none. */
type Counters = { stats: Record<string, any>; error?: undefined } | { stats?: undefined; error: string };

export function tierOf(sortOrder: string): RuleTier {
  const head = String(sortOrder ?? '').split('.')[0];
  const group = /^\d+$/.test(head) ? Number(head) : NaN;
  if (!Number.isFinite(group) || group < 1) return 'other';
  if (group <= 10000 || group === 500000) return 'automatic';
  if (group === 200000) return 'floating';
  if (group >= 300000 && group < 400000) return 'group';
  if (group === 400000) return 'interface';
  if (group === 600000) return 'not applied';
  return 'other';
}

/** Groups OPNsense makes itself, and the devices pf puts in them. */
const VPN_GROUPS: Record<string, RegExp> = { wireguard: /^wg\d/, openvpn: /^ovpn/ };
const rowKey = (r: any) => String(r.uuid || `${r.sort_order}|${r.description}`);
const neg = (not: unknown, v: unknown) => `${not === true || String(not) === '1' ? '!' : ''}${v ?? ''}`;

/**
 * Source and destination of a rule. On 25.1 OPNsense gives those of the classic
 * page as they are in config.xml, `{any | network | address, port, not}`, next
 * to empty `source_net` fields: shown as they are, every rule read "any -> any".
 */
function ends(r: any): { source: string; destination: string; port: string } {
  const end = (side: 'source' | 'destination') => {
    const o = r[side];
    if (!o || typeof o !== 'object' || Array.isArray(o)) return { net: neg(r[`${side}_not`], r[`${side}_net`]), port: String(r[`${side}_port`] ?? '') };
    const set = (v: unknown) => v !== undefined && v !== null && v !== '' && String(v) !== '0';
    return { net: neg(set(o.not) ? '1' : '0', set(o.any) ? 'any' : o.network || o.address || 'any'), port: String(o.port ?? '') };
  };
  const [source, destination] = [end('source'), end('destination')];
  return { source: source.net, destination: destination.net, port: destination.port };
}

export class RuleOrderResource {
  constructor(private client: OPNSenseAPIClient) {}

  /**
   * From 25.1.5 until 26.1.1, search_rule without an `interface` returns only
   * floating and multi-interface rules. Find the stored rules it left out
   * (filter/get has them all) and fetch their interfaces one by one.
   */
  private async completeRows(rows: any[]): Promise<any[]> {
    const have = new Set(rows.map(rowKey));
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
      for (const r of res?.rows ?? []) if (!have.has(rowKey(r))) { have.add(rowKey(r)); out.push(r); }
    }
    return out;
  }

  /**
   * Enabled rules that are not in the API's rule model: those of the classic
   * rules page and automatic ones, marked `legacy`. From 26.1 on every search
   * has them (there are always automatic ones). Before, only `show_all` does,
   * and only for the interface asked for.
   */
  private async nonModelRows(rows: any[]): Promise<any[]> {
    if (rows.some(r => r.legacy)) return rows.filter(r => r.legacy);
    const choices = (await this.client.get('/firewall/filter/getRule'))?.rule?.interface ?? {};
    const found = new Map<string, any>();
    for (const iface of ['', ...Object.keys(choices).filter(Boolean)]) {
      const res: any = await this.client.search('/firewall/filter/search_rule', {
        current: 1, rowCount: -1, show_all: '1', ...(iface ? { interface: iface } : {}),
      });
      for (const r of res?.rows ?? []) if (r.legacy) found.set(rowKey(r), r);
    }
    return [...found.values()];
  }

  /** The enabled rules of the classic rules page, in evaluation order. */
  async classic(): Promise<OrderedRule[]> {
    const res: any = await this.client.search('/firewall/filter/search_rule', { current: 1, rowCount: -1 });
    return this.ordered(await this.nonModelRows(res?.rows ?? []), {}).filter(r => r.tier !== 'automatic');
  }

  /**
   * pf's counters by rule. `rule_stats` is for keys that may read it: from 26.7
   * on that takes "All pages". There, `show_all` puts the same counters in the rows.
   * Up to 25.7 a search leaves rules out, but limited keys can read rule_stats.
   */
  private async counters(searchHasAll: boolean): Promise<Counters> {
    let error: string;
    try {
      const res: any = await this.client.get('/firewall/filter_util/rule_stats');
      if (res?.stats && typeof res.stats === 'object') return { stats: res.stats };
      error = `OPNsense answered ${JSON.stringify(res)?.slice(0, 100)}`;
    } catch (e: any) {
      error = e.message;
    }
    if (searchHasAll) try {
      const res: any = await this.client.search('/firewall/filter/search_rule', { current: 1, rowCount: -1, show_all: '1' });
      const counted = (res?.rows ?? []).filter((r: any) => r.packets !== undefined);
      if (counted.length) return { stats: Object.fromEntries(counted.map((r: any) => [r.uuid, r])) };
    } catch { /* the first error says it */ }
    return { error };
  }

  /** The interfaces and groups a rule can have: identifier and name. */
  private async interfaces(): Promise<Record<string, any>> {
    return (await this.client.get('/firewall/filter/getRule'))?.rule?.interface ?? {};
  }

  /**
   * The rules that apply to an interface: a test, and what to say about it.
   * OPNsense knows which groups the interface is in, except for those it makes
   * itself: pf puts every WireGuard and OpenVPN device in one, but the search
   * does not know their members. For a rule on every interface but the given ones
   * (interfacenot), the search is right from 26.1 on (`knowsInverted`); before,
   * it lists the rule for exactly the interfaces it excludes.
   */
  private async applying(iface: string, choices: Record<string, any>, knowsInverted: boolean): Promise<{ applies: (r: any) => boolean; note: string }> {
    const on = async (id: string) => new Set<string>(((await this.client.search<any>('/firewall/filter/search_rule', {
      current: 1, rowCount: -1, show_all: '1', interface: id,
    }))?.rows ?? []).map(rowKey));
    const own = await on(iface);
    const inverted = (r: any) => !['', '0', 'false'].includes(String(r.interfacenot ?? ''));
    const applying = (byGroup: Set<string>[]) => (r: any) => {
      const lists = [own, ...byGroup].map(rules => rules.has(rowKey(r)));
      if (!inverted(r)) return lists.some(Boolean);
      return knowsInverted ? lists.every(Boolean) : !lists.some(Boolean);
    };
    const vpn = Object.keys(VPN_GROUPS).filter(id => Object.hasOwn(choices, id));
    if (!vpn.length || !/^(wan|lan|opt\d+)$/.test(iface)) return { applies: applying([]), note: '' };

    // The device tells the group. Unknown (no privilege, or no device now): show the rules rather than hide them.
    const label = String(choices[iface]?.value ?? '').toLowerCase();
    let unknown = 'OPNsense does not list its device';
    const names = await this.client.getEitherSpelling<Record<string, string>>(
      '/diagnostics/interface/get_interface_names', '/diagnostics/interface/getInterfaceNames').catch((e: any) => { unknown = e.message; return {}; });
    const device = Object.entries(names ?? {}).find(([, name]) => String(name).toLowerCase() === label)?.[0];
    const groups = vpn.filter(id => device === undefined || VPN_GROUPS[id].test(device));
    const byGroup = await Promise.all(groups.map(on));
    return {
      // Not known to be in the group: a rule on every interface but the group stays listed.
      applies: device === undefined ? r => (inverted(r) ? applying([]) : applying(byGroup))(r) : applying(byGroup),
      note: device === undefined
        ? ` The rules on ${groups.join(' and ')} are listed too, but apply only if this is such an interface, which could not be checked: ${unknown}.` : '',
    };
  }

  async list(opts: { interface?: string; unusedOnly?: boolean; includeAutomatic?: boolean } = {}): Promise<{
    rules: OrderedRule[]; note: string;
  }> {
    const [rulesRes, choices]: [any, Record<string, any>] = await Promise.all([
      this.client.search('/firewall/filter/search_rule', { current: 1, rowCount: -1 }),
      opts.interface ? this.interfaces() : {},
    ]);
    const iface = opts.interface ? choose('interface', opts.interface.trim(), choices) : undefined;
    // From 26.1 on every search has all rules, automatic ones included.
    const since261 = (rulesRes?.rows ?? []).some((r: any) => r.legacy);
    const counters = await this.counters(since261);
    if (opts.unusedOnly && !counters.stats) {
      throw new Error(`Cannot tell which rules are unused: the packet counters could not be read: ${counters.error}`);
    }
    const stats = counters.stats ?? {};
    const found: any[] = rulesRes?.rows ?? [];
    let rows = await this.completeRows(found);
    let missing = '';
    if (!found.some(r => r.legacy)) {
      try {
        rows = [...rows, ...await this.nonModelRows(found)];
      } catch (error: any) {
        missing = ` NOT COMPLETE: the rules of the classic rules page and the automatic rules could not be read: ${error.message}`;
      }
    }
    let rules = this.ordered(rows, stats);

    if (!opts.includeAutomatic) rules = rules.filter(r => r.tier !== 'automatic');
    if (iface) {
      const { applies, note } = await this.applying(iface, choices, since261);
      const applied = new Set(rows.filter(applies).map(r => String(r.uuid)));
      rules = rules.filter(r => applied.has(r.uuid));
      missing += note;
    }
    const uncounted = counters.stats ? rules.filter(r => r.enabled && r.packets === null).length : 0;
    if (opts.unusedOnly) rules = rules.filter(r => r.enabled && r.packets === 0);

    return {
      rules,
      note: 'Rules are in evaluation order: the tier (automatic, floating, group, interface) outranks the sequence ' +
        'number. Packet counters count since the ruleset was last loaded, so a 0 after a recent reload ' +
        'or reboot does not prove a rule is unused.' +
        (counters.stats ? '' : ` NO COUNTERS: packets and states are null, because the counters could not be read: ${counters.error}`) +
        (uncounted ? ` ${uncounted} enabled rule(s) ${opts.unusedOnly ? 'left out: they' : ''} have no counters (packets null): pf has not loaded them, or OPNsense gave none.` : '') +
        missing,
    };
  }

  private ordered(input: any[], stats: Record<string, any>): OrderedRule[] {
    const rows = [...input].sort((a, b) =>
      String(a.sort_order ?? '').localeCompare(String(b.sort_order ?? ''), 'en', { numeric: true }));

    return rows.map((r: any, i: number) => {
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
        ...ends(r),
        description: String(r.description ?? r.descr ?? ''),
        packets: st ? Number(st.packets ?? 0) : null,
        states: st ? Number(st.states ?? 0) : null,
      };
    });
  }
}
