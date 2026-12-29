// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Gateways, gateway groups and the routing table over the OPNsense API.
//   gateways (routing/settings)          24.1+
//   gateway groups (routing/group_settings) 26.7+
//   routing table (diagnostics/interface)  get_routes 19.7+, del_route 20.1+
import { OPNSenseAPIClient, OPNSenseAPIError } from '../../api/client.js';
import { assertApplied } from '../apply.js';
import { onInterface } from '../network/interface-names.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const bool = (v: unknown) => ['1', 'true', 'yes'].includes(String(v).toLowerCase());
const flag = (v: boolean) => (v ? '1' : '0');

/** A get_* model node as set_* expects it: option lists become their selected keys. */
export function flattenOptions(node: Record<string, any>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(node)) {
    if (v && typeof v === 'object') {
      out[k] = Object.keys(v).filter(o => Number(v[o]?.selected) === 1).join(',');
    } else if (v !== null && v !== undefined) {
      out[k] = String(v);
    }
  }
  return out;
}

export interface Gateway {
  uuid: string; name: string; interface: string; protocol: string; address: string;
  monitor: string; monitoringDisabled: boolean; priority: number; weight: number;
  isDefault: boolean; disabled: boolean; forceDown: boolean; dynamic: boolean;
  status: string; loss: string; delay: string; description: string;
}

export interface GatewayChanges {
  disabled?: boolean; monitor?: string; monitorDisable?: boolean; priority?: number; weight?: number;
  forceDown?: boolean; description?: string; defaultGateway?: boolean;
  latencyLow?: number; latencyHigh?: number; lossLow?: number; lossHigh?: number;
}

export interface GatewayGroupInput {
  name?: string;
  tiers?: string[][];        // tiers[0] = tier 1 gateway names, ... up to 5 tiers
  trigger?: 'down' | 'downloss' | 'downlatency' | 'downlosslatency';
  poolOptions?: '' | 'round-robin' | 'round-robin sticky-address';
  description?: string;
}

export interface WriteResult { dryRun: boolean; uuid?: string; detail?: unknown }

export class GatewayResource {
  constructor(private client: OPNSenseAPIClient) {}

  async list(): Promise<Gateway[]> {
    const res: any = await this.client.search('/routing/settings/search_gateway', { current: 1, rowCount: -1 });
    return (res?.rows ?? []).map((r: any) => ({
      uuid: String(r.uuid ?? ''),
      name: String(r.name ?? ''),
      interface: String(r.interface_descr || r.interface || ''),
      protocol: r.ipprotocol === 'inet6' ? 'IPv6' : 'IPv4',
      address: String(r.gateway ?? ''),
      monitor: String(r.monitor ?? ''),
      monitoringDisabled: bool(r.monitor_disable),
      priority: Number(r.priority ?? 0),
      weight: Number(r.weight ?? 1),
      isDefault: bool(r.defaultgw),
      disabled: bool(r.disabled),
      forceDown: bool(r.force_down),
      dynamic: bool(r.dynamic),
      status: String(r.status ?? ''),
      loss: String(r.loss ?? ''),
      delay: String(r.delay ?? ''),
      description: String(r.descr ?? ''),
    }));
  }

  /** Gateway by uuid or name (case-insensitive). */
  async resolve(id: string): Promise<Gateway> {
    const all = await this.list();
    const hit = all.find(g => g.uuid === id) ?? all.find(g => g.name.toLowerCase() === id.toLowerCase());
    if (!hit) throw new Error(`No gateway "${id}". Gateways: ${all.map(g => g.name).join(', ')}`);
    return hit;
  }

  /** Change settings of one gateway, then apply the routing configuration. */
  async update(id: string, c: GatewayChanges): Promise<WriteResult> {
    const gw = await this.resolve(id);
    const item: Record<string, string> = {};
    if (c.disabled !== undefined) item.disabled = flag(c.disabled);
    if (c.monitor !== undefined) item.monitor = c.monitor;
    if (c.monitorDisable !== undefined) item.monitor_disable = flag(c.monitorDisable);
    if (c.priority !== undefined) item.priority = String(c.priority);
    if (c.weight !== undefined) item.weight = String(c.weight);
    if (c.forceDown !== undefined) item.force_down = flag(c.forceDown);
    if (c.description !== undefined) item.descr = c.description;
    if (c.defaultGateway !== undefined) item.defaultgw = flag(c.defaultGateway);
    if (c.latencyLow !== undefined) item.latencylow = String(c.latencyLow);
    if (c.latencyHigh !== undefined) item.latencyhigh = String(c.latencyHigh);
    if (c.lossLow !== undefined) item.losslow = String(c.lossLow);
    if (c.lossHigh !== undefined) item.losshigh = String(c.lossHigh);
    if (!Object.keys(item).length) throw new Error('Nothing to change: give at least one setting.');
    // A dynamic gateway that was never edited is "virtual": its uuid is its
    // name and nothing is stored yet. As the GUI does, read its current
    // settings by name and post them all with the change to set_gateway/<name>,
    // which stores it under a new uuid.
    let payload: Record<string, string> = item;
    if (!UUID_RE.test(gw.uuid)) {
      const cur: any = await this.client.get(`/routing/settings/get_gateway/${encodeURIComponent(gw.uuid)}`);
      payload = { ...flattenOptions(cur?.gateway_item ?? {}), ...item };
    }
    const res: any = await this.client.post(`/routing/settings/set_gateway/${encodeURIComponent(gw.uuid)}`, { gateway_item: payload });
    if (res?.dryRun) return { dryRun: true, uuid: gw.uuid, detail: item };
    if (res?.result !== 'saved') throw new Error(`OPNsense refused the change: ${JSON.stringify(res?.validations ?? res)}`);
    assertApplied(await this.client.post('/routing/settings/reconfigure', {}), 'The gateway change');
    return { dryRun: false, uuid: gw.uuid, detail: item };
  }

  // ---- gateway groups (26.7+) ----

  async listGroups(): Promise<any[]> {
    const res: any = await this.client.search('/routing/group_settings/search', { current: 1, rowCount: -1 });
    return (res?.rows ?? []).map((r: any) => ({
      uuid: String(r.uuid ?? ''),
      name: String(r.name ?? ''),
      tiers: [r.item, r.item2, r.item3, r.item4, r.item5]
        .map((t: any) => String(t ?? '').split(',').map(s => s.trim()).filter(Boolean))
        .filter((t: string[]) => t.length),
      trigger: String(r['%trigger'] ?? r.trigger ?? ''),
      poolOptions: String(r['%poolopts'] ?? r.poolopts ?? ''),
      description: String(r.descr ?? ''),
    }));
  }

  private groupPayload(g: GatewayGroupInput): Record<string, string> {
    const out: Record<string, string> = {};
    if (g.name !== undefined) out.name = g.name;
    if (g.tiers !== undefined) {
      if (!g.tiers.length || !g.tiers[0]?.length) throw new Error('Tier 1 needs at least one gateway.');
      if (g.tiers.length > 5) throw new Error('At most 5 tiers.');
      ['item', 'item2', 'item3', 'item4', 'item5'].forEach((k, i) => { out[k] = (g.tiers![i] ?? []).join(','); });
    }
    if (g.trigger !== undefined) out.trigger = g.trigger;
    if (g.poolOptions !== undefined) out.poolopts = g.poolOptions;
    if (g.description !== undefined) out.descr = g.description;
    return out;
  }

  private async groupUuid(id: string): Promise<string> {
    // Also a UUID: OPNsense would create a group for one it does not know.
    const hit = (await this.listGroups()).find(g => g.uuid === id || g.name.toLowerCase() === id.toLowerCase());
    if (!hit) throw new Error(`No gateway group "${id}".`);
    return hit.uuid;
  }

  private async groupWrite(path: string, body: unknown, ok: string): Promise<WriteResult> {
    const res: any = await this.client.post(path, body);
    if (res?.dryRun) return { dryRun: true, detail: body };
    if (res?.result !== ok) throw new Error(`OPNsense refused the change: ${JSON.stringify(res?.validations ?? res)}`);
    assertApplied(await this.client.post('/routing/group_settings/reconfigure', {}), 'The gateway group change');
    return { dryRun: false, uuid: res?.uuid, detail: body };
  }

  async createGroup(g: GatewayGroupInput): Promise<WriteResult> {
    if (!g.name || !g.tiers) throw new Error('A new group needs a name and tiers.');
    return this.groupWrite('/routing/group_settings/add', { gateway_group: this.groupPayload({ trigger: 'down', ...g }) }, 'saved');
  }

  async updateGroup(id: string, g: GatewayGroupInput): Promise<WriteResult> {
    const payload = this.groupPayload(g);
    if (!Object.keys(payload).length) throw new Error('Nothing to change.');
    return this.groupWrite(`/routing/group_settings/set/${await this.groupUuid(id)}`, { gateway_group: payload }, 'saved');
  }

  async deleteGroup(id: string): Promise<WriteResult> {
    return this.groupWrite(`/routing/group_settings/del/${await this.groupUuid(id)}`, {}, 'deleted');
  }

  // ---- routing table ----

  async routes(opts: { family?: 'ipv4' | 'ipv6'; interface?: string; destination?: string } = {}): Promise<any[]> {
    const res: any = await this.client.getEitherSpelling('/diagnostics/interface/get_routes', '/diagnostics/interface/getRoutes');
    let rows: any[] = Array.isArray(res) ? res : (res?.rows ?? []);
    if (opts.family) rows = rows.filter(r => r.proto === opts.family);
    if (opts.interface) {
      rows = rows.filter(await onInterface(this.client, opts.interface, rows, r => ({ device: r.netif, description: r.intf_description }), 'routes'));
    }
    if (opts.destination) rows = rows.filter(r => String(r.destination).includes(opts.destination!));
    return rows.map(r => ({
      family: r.proto, destination: r.destination, gateway: r.gateway, flags: r.flags,
      interface: r.intf_description || r.netif, device: r.netif, mtu: r.mtu, expire: r.expire || undefined,
    }));
  }

  /** Remove one route from the kernel table (not from the configuration). */
  async deleteRoute(destination: string, gateway: string, family: 'ipv4' | 'ipv6' = 'ipv4'): Promise<WriteResult> {
    const res: any = await this.client.post('/diagnostics/interface/del_route', { destination, gateway, family })
      .catch(error => {
        if (!(error instanceof OPNSenseAPIError) || error.statusCode !== 403) throw error;
        throw new Error('OPNsense refused this API key. No privilege covers removing a route, so it needs a user with "All pages".');
      });
    if (res?.dryRun) return { dryRun: true };
    if (res?.message !== 'found') {
      throw new Error(res?.message === 'not_found'
        ? `No route to ${destination} via ${gateway} (${family}); list_routes shows the exact values.`
        : `Route not removed: ${JSON.stringify(res)}`);
    }
    return { dryRun: false, detail: res };
  }
}
