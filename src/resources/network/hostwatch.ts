// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Hosts seen on the network by hostwatch (Interfaces > Neighbors > Automatic
// Discovery), with or without a DHCP lease. OPNsense 25.7.11+.
import { OPNSenseAPIClient } from '../../api/client.js';
import { onInterface } from './interface-names.js';

export interface DiscoveredHost {
  mac: string;
  ip: string;
  interface: string;
  manufacturer?: string;
  /** From 26.1 on. */
  firstSeen?: string;
  lastSeen?: string;
}

const bare = (mac: string) => mac.toLowerCase().replace(/[:-]/g, '');

export class HostwatchResource {
  constructor(private client: OPNSenseAPIClient) {}

  async list(f: { search?: string; interface?: string; mac?: string; limit?: number } = {}): Promise<{ total: number; hosts: DiscoveredHost[]; note?: string }> {
    const r: any = await this.client.search('/hostdiscovery/service/search', { current: 1, rowCount: -1, searchPhrase: f.search ?? '' });
    const rows = (r?.rows ?? []) as any[];
    // 25.7 answers with device names and without times.
    const byDevice = rows.length > 0 && rows[0].last_seen === undefined;
    const names: Record<string, string> = byDevice
      ? await this.client.getEitherSpelling<any>('/diagnostics/interface/get_interface_names', '/diagnostics/interface/getInterfaceNames').catch(() => ({}))
      : {};
    const all = rows
      .map(h => ({
        mac: h.ether_address, ip: h.ip_address, interface: names?.[h.interface_name] ?? h.interface_name, device: byDevice ? h.interface_name : undefined, manufacturer: h.organization_name || undefined,
        firstSeen: h.first_seen || undefined, lastSeen: h.last_seen || undefined,
      }));
    const here = f.interface && all.length ? await onInterface(this.client, f.interface, all, h => ({ device: h.device, description: h.interface === h.device ? undefined : h.interface }), 'hosts') : () => true;
    const hosts = all.filter(here)
      .filter(h => !f.mac || bare(String(h.mac)).includes(bare(f.mac)))
      .map(({ device: _device, ...h }) => h)
      .sort((a, b) => (b.lastSeen ?? '').localeCompare(a.lastSeen ?? ''));
    const note = !rows.length ? 'Nothing found. If this is empty without filters too, automatic discovery may be off (Interfaces > Neighbors > Automatic Discovery).'
      : rows[0].source === 'arp-ndp' ? 'Automatic discovery is off, so these are only the hosts in the ARP and NDP tables now (Interfaces > Neighbors > Automatic Discovery).'
        : !hosts.length ? `No hosts on "${f.interface}". Interfaces: ${[...new Set(rows.map(h => names?.[h.interface_name] ?? h.interface_name))].join(', ')}` : undefined;
    return {
      total: hosts.length, hosts: hosts.slice(0, Math.min(Math.max(Math.trunc(f.limit || 100), 1), 5000)),
      ...(note ? { note } : {}),
    };
  }

  async byMac(mac: string): Promise<DiscoveredHost[]> {
    const want = bare(mac);
    // Filtered before the limit, so a large network does not hide it.
    return (await this.list({ mac: want, limit: 5000 })).hosts;
  }
}
