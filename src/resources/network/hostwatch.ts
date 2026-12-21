// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Hosts seen on the network by hostwatch (Interfaces > Neighbors > Automatic
// Discovery), with or without a DHCP lease. OPNsense 25.7.11+.
import { OPNSenseAPIClient } from '../../api/client.js';

export interface DiscoveredHost {
  mac: string;
  ip: string;
  interface: string;
  manufacturer?: string;
  firstSeen: string;
  lastSeen: string;
}

const bare = (mac: string) => mac.toLowerCase().replace(/[:-]/g, '');

export class HostwatchResource {
  constructor(private client: OPNSenseAPIClient) {}

  async list(f: { search?: string; interface?: string; limit?: number } = {}): Promise<{ total: number; hosts: DiscoveredHost[]; note?: string }> {
    const r: any = await this.client.post('/hostdiscovery/service/search', { current: 1, rowCount: -1, searchPhrase: f.search ?? '' });
    const want = f.interface?.toLowerCase();
    const hosts = ((r?.rows ?? []) as any[])
      .map(h => ({
        mac: h.ether_address, ip: h.ip_address, interface: h.interface_name, manufacturer: h.organization_name || undefined,
        firstSeen: h.first_seen, lastSeen: h.last_seen,
      }))
      .filter(h => !want || String(h.interface).toLowerCase() === want)
      .sort((a, b) => String(b.lastSeen).localeCompare(String(a.lastSeen)));
    return {
      total: hosts.length, hosts: hosts.slice(0, Math.min(Math.max(Math.trunc(f.limit || 100), 1), 5000)),
      ...(hosts.length ? {} : { note: 'Nothing found. If this is empty without filters too, automatic discovery may be off (Interfaces > Neighbors > Automatic Discovery).' }),
    };
  }

  async byMac(mac: string): Promise<DiscoveredHost[]> {
    const want = bare(mac);
    return (await this.list({ limit: 5000 })).hosts.filter(h => bare(String(h.mac)).includes(want));
  }
}
