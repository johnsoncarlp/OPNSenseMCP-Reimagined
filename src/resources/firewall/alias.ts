// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Firewall aliases (Firewall: Aliases) via the MVC alias API.
import { isIP } from 'node:net';
import { OPNSenseAPIClient, isDryRunResponse } from '../../api/client.js';
import { assertApplied } from '../apply.js';

export interface FirewallAlias {
  uuid: string;
  name: string;
  type: string;            // host | network | port | url | urltable | geoip | networkgroup | mac | asn | ...
  enabled: boolean;
  content: string[];       // one entry per element
  description: string;
  currentItems?: number;   // entries currently loaded in the pf table
  lastUpdated?: string;
}

export interface AliasInput {
  name: string;
  type: string;
  content: string[];
  description?: string;
  enabled?: boolean;
}

export interface AliasUpdate {
  content?: string[];       // replaces the whole list
  addEntries?: string[];    // appended if not present
  removeEntries?: string[]; // removed if present
  description?: string;
  enabled?: boolean;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;


/** An address or network: its version, value with host bits cleared, and prefix length. */
export interface Cidr { v: 4 | 6; n: bigint; bits: number }

/**
 * Parses "192.0.2.5", "192.0.2.5/24" or "2001:DB8:0:0::1/64" (#227). Host bits are
 * cleared, as pf does. Returns null for anything else.
 */
export function parseCidr(text: string): Cidr | null {
  const [ip = '', bits, extra] = text.trim().split('/');
  const v = isIP(ip);
  // A zone (fe80::1%em0) passes isIP, but pf tables take none and the URL parser throws on it.
  if (!v || ip.includes('%') || extra !== undefined || (bits !== undefined && !/^\d{1,3}$/.test(bits))) return null;
  const max = v === 6 ? 128 : 32;
  const len = bits === undefined ? max : Number(bits);
  if (len > max) return null;
  let n = 0n;
  if (v === 4) {
    for (const o of ip.split('.')) n = (n << 8n) + BigInt(Number(o));
  } else {
    // The URL parser writes IPv6 in its shortest form, without a dotted IPv4 part.
    const host = new URL(`http://[${ip}]/`).hostname.slice(1, -1);
    const [head, tail] = host.includes('::') ? host.split('::') : [host, undefined];
    const left = head ? head.split(':') : [];
    const right = tail ? tail.split(':') : [];
    const groups = tail === undefined ? left : [...left, ...Array(8 - left.length - right.length).fill('0'), ...right];
    for (const g of groups) n = (n << 16n) + BigInt(parseInt(g, 16));
  }
  const hostBits = BigInt(max - len);
  return { v: v as 4 | 6, n: (n >> hostBits) << hostBits, bits: len };
}

/** pf's form: the address alone for a single host, else address/prefix. */
export function formatCidr(c: Cidr): string {
  let ip: string;
  if (c.v === 4) {
    ip = [24n, 16n, 8n, 0n].map(s => String((c.n >> s) & 255n)).join('.');
  } else {
    const groups = Array.from({ length: 8 }, (_, i) => ((c.n >> BigInt(112 - 16 * i)) & 0xffffn).toString(16));
    ip = new URL(`http://[${groups.join(':')}]/`).hostname.slice(1, -1);
  }
  return c.bits === (c.v === 6 ? 128 : 32) ? ip : `${ip}/${c.bits}`;
}

const sameCidr = (a: Cidr | null, b: Cidr) => !!a && a.v === b.v && a.n === b.n && a.bits === b.bits;

export class FirewallAliasResource {
  constructor(private client: OPNSenseAPIClient) {}

  async list(search = ''): Promise<FirewallAlias[]> {
    const res = await this.client.search<any>('/firewall/alias/searchItem', {
      current: 1, rowCount: -1, searchPhrase: search,
    });
    return (Array.isArray(res?.rows) ? res.rows : []).map(FirewallAliasResource.fromRow);
  }

  /** Accepts an alias name or uuid. */
  async get(nameOrUuid: string): Promise<FirewallAlias | null> {
    const uuid = await this.resolveUuid(nameOrUuid);
    if (!uuid) return null;
    const res = await this.client.get<any>(`/firewall/alias/getItem/${uuid}`);
    // For an unknown UUID OPNsense answers with the empty form.
    return res?.alias?.name ? FirewallAliasResource.fromItem(uuid, res.alias) : null;
  }

  async create(input: AliasInput): Promise<{ uuid?: string; dryRun?: boolean }> {
    const res = await this.client.post<any>('/firewall/alias/addItem', {
      alias: {
        enabled: input.enabled === false ? '0' : '1',
        name: input.name,
        type: input.type,
        content: FirewallAliasResource.joinContent(input.content),
        description: input.description ?? '',
      },
    });
    FirewallAliasResource.assertSaved(res, `create alias ${input.name}`);
    await this.apply();
    return res?.dryRun ? { dryRun: true } : { uuid: res.uuid };
  }

  /**
   * Partial update: only the fields given are posted (setItem leaves the rest
   * untouched), so credentials and other settings are never round-tripped.
   */
  async update(nameOrUuid: string, change: AliasUpdate): Promise<FirewallAlias & { dryRun?: boolean }> {
    const current = await this.get(nameOrUuid);
    if (!current) throw new Error(`Alias ${nameOrUuid} not found`);

    const alias: Record<string, string> = {};
    if (change.content || change.addEntries || change.removeEntries) {
      alias.content = FirewallAliasResource.joinContent(
        FirewallAliasResource.editContent(current.content, change)
      );
    }
    if (change.description !== undefined) alias.description = change.description;
    if (change.enabled !== undefined) alias.enabled = change.enabled ? '1' : '0';
    if (Object.keys(alias).length === 0) return current;

    const res = await this.client.post<any>(`/firewall/alias/setItem/${current.uuid}`, { alias });
    FirewallAliasResource.assertSaved(res, `update alias ${current.name}`);
    await this.apply();
    if (res?.dryRun) {
      // Nothing was written: report what the alias would become, flagged.
      return {
        ...current,
        ...(alias.content !== undefined ? { content: alias.content ? alias.content.split('\n') : [] } : {}),
        ...(alias.description !== undefined ? { description: alias.description } : {}),
        ...(alias.enabled !== undefined ? { enabled: alias.enabled === '1' } : {}),
        dryRun: true,
      };
    }
    return (await this.get(current.uuid)) ?? current;
  }

  /** OPNsense refuses to delete an alias that a rule or another alias still uses. */
  async delete(nameOrUuid: string): Promise<{ dryRun?: boolean }> {
    const uuid = await this.resolveUuid(nameOrUuid);
    if (!uuid) throw new Error(`Alias ${nameOrUuid} not found`);
    const res = await this.client.post<any>(`/firewall/alias/delItem/${uuid}`, {});
    if (res?.result !== 'deleted' && !res?.dryRun) {
      throw new Error(`Failed to delete alias ${nameOrUuid}: ${JSON.stringify(res)}`);
    }
    await this.apply();
    return res?.dryRun ? { dryRun: true } : {};
  }

  /** Load the saved aliases into pf (Firewall: Aliases "Apply"). */
  async apply(): Promise<void> {
    assertApplied(await this.client.post('/firewall/alias/reconfigure', {}), 'The alias change');
  }

  /**
   * What an alias holds in pf right now (alias_util/list, 19.7+): host
   * aliases resolved to addresses, MAC aliases to every address seen, URL
   * tables to their downloaded entries.
   */
  async liveContents(name: string, limit = 500): Promise<{ alias: string; total: number; entries: string[]; truncated: boolean }> {
    if (!/^[A-Za-z0-9_]+$/.test(name)) throw new Error(`Not an alias name: ${name}`);
    const res: any = await this.client.search(`/firewall/alias_util/list/${name}`, { current: 1, rowCount: -1 });
    const entries: string[] = (res?.rows ?? []).map((r: any) => String(r.ip ?? r.address ?? Object.values(r)[0] ?? ''));
    return { alias: name, total: Number(res?.total ?? entries.length), entries: entries.slice(0, limit), truncated: entries.length > limit };
  }

  /** Every alias (pf table) that contains this address right now (19.7+). */
  async aliasesContaining(ip: string): Promise<string[]> {
    const res: any = await this.client.post('/firewall/alias_util/find_references', { ip });
    if (res?.status !== 'ok') throw new Error(`Lookup failed: ${JSON.stringify(res)}`);
    // Internal tables (__opt3_network) are interface networks; keep them but make them readable.
    return (res.matches ?? []).map((m: string) => m.replace(/^__(.+)_network$/, '$1 network'));
  }

  /**
   * Add an address to, or remove one from, the live table of an external
   * alias, or empty it (#40). Only pf changes: nothing is saved, and the
   * table keeps the change until the alias is loaded again. For host and
   * network aliases OPNsense would save the change in the configuration, so
   * those are refused here: that is update_firewall_alias's job.
   */
  async changeTable(name: string, action: 'add' | 'delete' | 'flush', address?: string): Promise<{ alias: string; action: string; address?: string; entries: number; dryRun?: boolean; present?: boolean }> {
    if (!/^[A-Za-z0-9_]+$/.test(name)) throw new Error(`Not an alias name: ${name}`);
    const alias = await this.get(name);
    if (!alias) throw new Error(`There is no alias "${name}"`);
    if (alias.type !== 'external') {
      throw new Error(`"${name}" is a ${alias.type} alias. Only external aliases are changed in the live table alone; ` +
        `for this one OPNsense would also save the change, so use update_firewall_alias.`);
    }
    // pf lists an address in its own form: lower case, IPv6 shortened, a network without
    // its host bits. So the address is sent in that form and compared as a number (#227).
    let wanted: Cidr | undefined;
    const given = address;
    if (action !== 'flush') {
      wanted = parseCidr(String(address ?? '')) ?? undefined;
      if (!wanted) throw new Error(`Not an address or network: ${address}`);
      address = formatCidr(wanted);
    }
    const res: any = await this.client.post(`/firewall/alias_util/${action}/${name}`, action === 'flush' ? {} : { address });
    if (isDryRunResponse(res)) return { alias: name, action, address, entries: 0, dryRun: true };
    if (res?.status !== 'done') throw new Error(`OPNsense did not ${action === 'flush' ? 'empty the table' : action + ' the address'}: ${JSON.stringify(res)}`);
    const { entries, total } = await this.liveContents(name, 100000);
    const present = wanted === undefined ? undefined : entries.some(e => sameCidr(parseCidr(e), wanted!));
    if (action === 'add' && !present) throw new Error(`OPNsense answered "done", but ${address} is not in ${name}`);
    if (action === 'delete' && present) throw new Error(`OPNsense answered "done", but ${address} is still in ${name}`);
    if (action === 'flush' && total) throw new Error(`OPNsense answered "done", but ${name} still holds ${total} entries`);
    return { alias: name, action, ...(address ? { address } : {}), ...(address && given !== address ? { given } : {}), entries: total };
  }

  private async resolveUuid(nameOrUuid: string): Promise<string | null> {
    if (UUID_RE.test(nameOrUuid)) return nameOrUuid;
    const res = await this.client.get<any>(`/firewall/alias/getAliasUUID/${encodeURIComponent(nameOrUuid)}`);
    return typeof res?.uuid === 'string' && res.uuid ? res.uuid : null;
  }

  static editContent(current: string[], change: AliasUpdate): string[] {
    let next = change.content ? [...change.content] : [...current];
    for (const e of change.addEntries ?? []) if (!next.includes(e)) next.push(e);
    if (change.removeEntries?.length) next = next.filter(e => !change.removeEntries!.includes(e));
    return next.map(e => e.trim()).filter(Boolean);
  }

  /** The API takes alias content as newline-separated text. */
  static joinContent(entries: string[]): string {
    return entries.map(e => e.trim()).filter(Boolean).join('\n');
  }

  static fromRow(r: any): FirewallAlias {
    return {
      uuid: r.uuid,
      name: r.name,
      type: r.type,
      enabled: r.enabled === '1',
      content: typeof r.content === 'string' && r.content ? r.content.split('\n') : [],
      description: r.description ?? '',
      currentItems: r.current_items !== undefined && r.current_items !== '' ? Number(r.current_items) : undefined,
      lastUpdated: r.last_updated || undefined,
    };
  }

  /** getItem returns `type` and `content` as option maps; keep the selected keys. */
  static fromItem(uuid: string, a: any): FirewallAlias {
    const selected = (v: any): string[] =>
      v && typeof v === 'object'
        ? Object.entries(v).filter(([, o]: any) => o?.selected == 1).map(([k]) => k).filter(Boolean)
        : typeof v === 'string' && v ? v.split(/[\n,]/) : [];
    return {
      uuid,
      name: a.name,
      type: selected(a.type)[0] ?? '',
      enabled: a.enabled === '1',
      content: selected(a.content),
      description: a.description ?? '',
      currentItems: a.current_items !== undefined && a.current_items !== '' ? Number(a.current_items) : undefined,
      lastUpdated: a.last_updated || undefined,
    };
  }

  private static assertSaved(res: any, what: string): void {
    if (res?.result === 'saved' || res?.dryRun) return;
    const detail = res?.validations ? JSON.stringify(res.validations) : JSON.stringify(res);
    throw new Error(`Failed to ${what}: ${detail}`);
  }
}
