// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Who is connected: VPN > OpenVPN > Connection Status, VPN > IPsec > Status.
import { OPNSenseAPIClient } from '../../../api/client.js';

const ALL = { current: 1, rowCount: -1, searchPhrase: '' };

export class VpnSessionResource {
  constructor(private client: OPNSenseAPIClient) {}

  async openvpn(): Promise<unknown[]> {
    const r: any = await this.client.search('/openvpn/service/search_sessions', ALL);
    return ((r?.rows ?? []) as any[]).map(s => ({
      role: s.type, instance: s.description || s.id,
      // Enabled but absent from the running ones: no status at all.
      status: s.is_client ? 'connected' : s.status ?? 'not running',
      user: s.common_name || s.username || undefined, from: s.real_address || undefined,
      address: [s.virtual_address, s.virtual_ipv6_address].filter(Boolean).join(', ') || undefined,
      since: s.connected_since ?? s.connected_since__time_t_ ?? undefined,
      bytesIn: s.bytes_received === null || s.bytes_received === undefined ? undefined : Number(s.bytes_received),
      bytesOut: s.bytes_sent === null || s.bytes_sent === undefined ? undefined : Number(s.bytes_sent),
    }));
  }

  async ipsec(): Promise<{ connections: unknown[]; note?: string }> {
    const r: any = await this.client.search('/ipsec/sessions/search_phase1', ALL);
    const out: unknown[] = [];
    for (const c of (r?.rows ?? []) as any[]) {
      const children: any = c.connected ? await this.client.post('/ipsec/sessions/search_phase2', { ...ALL, id: c.name }) : null;
      out.push({
        connection: c.phase1desc || c.name, connected: Boolean(c.connected), version: c.version,
        local: c['local-addrs'], remote: c['remote-addrs'],
        bytesIn: c['bytes-in'], bytesOut: c['bytes-out'],
        tunnels: ((children?.rows ?? []) as any[]).map(t => ({
          name: t.phase2desc || t.name, state: t.state, remoteHost: t['remote-host'], localNetworks: t['local-ts'], remoteNetworks: t['remote-ts'],
          bytesIn: Number(t['bytes-in']), bytesOut: Number(t['bytes-out']), secondsUp: Number(t['install-time']),
        })),
      });
    }
    return { connections: out, ...(out.length ? {} : { note: 'None. OPNsense answers the same when IPsec is not running.' }) };
  }
}
