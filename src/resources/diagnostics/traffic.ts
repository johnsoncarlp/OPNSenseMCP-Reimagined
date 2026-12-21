// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Interface counters and live bandwidth (Interfaces > Diagnostics > Netstat,
// Reporting > Traffic).
import { OPNSenseAPIClient } from '../../api/client.js';

const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));
const num = (v: unknown) => (v === undefined || v === null || v === '' || v === '-' ? null : Number(v));
const megabits = (bits: unknown) => Number((Number(bits ?? 0) / 1e6).toFixed(3));
const mbit = (bytes: number, seconds: number) => megabits((bytes * 8) / seconds);

export class TrafficResource {
  constructor(private client: OPNSenseAPIClient) {}

  /**
   * Counters since boot, one row per interface. netstat also has a row per
   * address, which counts part of the same traffic: only the link row is used.
   * netstat gives incoming and outgoing drops the same name, and the outgoing
   * one, which comes last, is the one that survives in OPNsense's answer.
   */
  async statistics(want?: string): Promise<Array<Record<string, unknown>>> {
    const r: any = await this.client.getEitherSpelling(
      '/diagnostics/interface/get_interface_statistics', '/diagnostics/interface/getInterfaceStatistics');
    // `statistics` wraps the rows on some releases.
    const entries = Object.entries((r?.statistics ?? r ?? {}) as Record<string, any>);
    const byDevice = new Map<string, Record<string, unknown>>();
    for (const [key, n] of entries) {
      if (!n?.name || (byDevice.has(n.name) && !String(n.network ?? '').startsWith('<Link'))) continue;
      const label = /^\[(.+)\] \(/.exec(key)?.[1];
      byDevice.set(n.name, {
        device: n.name, name: label ?? n.name, mtu: num(n.mtu),
        in: { packets: num(n['received-packets']), bytes: num(n['received-bytes']), errors: num(n['received-errors']) },
        out: { packets: num(n['sent-packets']), bytes: num(n['sent-bytes']), errors: num(n['send-errors']), drops: num(n['dropped-packets']) },
        collisions: num(n.collisions),
      });
    }
    const rows = [...byDevice.values()];
    if (!want) return rows;
    const lc = want.toLowerCase();
    const hit = rows.filter(x => String(x.device).toLowerCase() === lc || String(x.name).toLowerCase() === lc);
    if (!hit.length) throw new Error(`Unknown interface "${want}". Interfaces: ${rows.map(x => `${x.device} (${x.name})`).join(', ')}`);
    return hit;
  }

  private async sample(): Promise<{ time: number; interfaces: Record<string, any> }> {
    const r: any = await this.client.get('/diagnostics/traffic/interface');
    return { time: Number(r?.time), interfaces: r?.interfaces ?? {} };
  }

  /** Bandwidth now: two readings, `seconds` apart. */
  async live(want: string | undefined, seconds = 3): Promise<{ seconds: number; interfaces: unknown[] }> {
    const first = await this.sample();
    const ids = this.pick(first.interfaces, want);
    await sleep(Math.min(Math.max(seconds || 3, 1), 30) * 1000);
    const second = await this.sample();
    const elapsed = second.time - first.time;
    if (!(elapsed > 0)) throw new Error('OPNsense returned two readings with the same time; try again.');
    const rate = (id: string, key: string) => Math.max(Number(second.interfaces[id]?.[key] ?? 0) - Number(first.interfaces[id]?.[key] ?? 0), 0);
    return {
      seconds: Number(elapsed.toFixed(1)),
      interfaces: ids.filter(id => second.interfaces[id]).map(id => ({
        interface: id, name: second.interfaces[id].name, device: second.interfaces[id].device,
        inMbps: mbit(rate(id, 'bytes received'), elapsed), outMbps: mbit(rate(id, 'bytes transmitted'), elapsed),
        inPacketsPerSecond: Math.round(rate(id, 'packets received') / elapsed), outPacketsPerSecond: Math.round(rate(id, 'packets transmitted') / elapsed),
        newErrors: rate(id, 'input errors') + rate(id, 'output errors'),
      })),
    };
  }

  /** The hosts using the most bandwidth right now (iftop, a 2 second sample). */
  async topTalkers(want: string | undefined, limit = 10): Promise<Record<string, unknown>> {
    const { interfaces } = await this.sample();
    const ids = this.pick(interfaces, want);
    const r: any = await this.client.get(`/diagnostics/traffic/top/${ids.join(',')}`);
    const out: Record<string, unknown> = {};
    for (const id of ids) {
      const part = r?.[id];
      if (!part) continue;
      const label = `${id} (${interfaces[id].name})`;
      if (part.status !== 'ok') { out[label] = `no answer: ${part.status}`; continue; }
      out[label] = ((part.records ?? []) as any[]).slice(0, Math.min(Math.max(Math.trunc(limit) || 10, 1), 200)).map(h => ({
        address: h.address, name: h.rname || undefined, inMbps: megabits(h.rate_bits_in), outMbps: megabits(h.rate_bits_out),
        peers: ((h.details ?? []) as any[]).sort((a, b) => b.rate_bits - a.rate_bits).slice(0, 3).map(d => d.address),
      }));
    }
    return out;
  }

  private pick(interfaces: Record<string, any>, want: string | undefined): string[] {
    const ids = Object.keys(interfaces);
    if (!want) return ids;
    const lc = want.toLowerCase();
    const hit = ids.filter(id => id.toLowerCase() === lc || String(interfaces[id].name ?? '').toLowerCase() === lc || String(interfaces[id].device ?? '').toLowerCase() === lc);
    if (!hit.length) throw new Error(`Unknown interface "${want}". Interfaces: ${ids.map(id => `${id} (${interfaces[id].name})`).join(', ')}`);
    return hit;
  }
}
