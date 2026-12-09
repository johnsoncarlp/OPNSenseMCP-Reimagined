// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// WireGuard (core since OPNsense 24.1; the os-wireguard plugin before that).
// Read-only: instances ("servers"), peers ("clients") and live handshakes.
import { OPNSenseAPIClient } from '../../../api/client.js';

export class WireGuardResource {
  constructor(private client: OPNSenseAPIClient) {}

  async overview(): Promise<{ enabled: boolean; instances: any[]; peers: any[]; status: any }> {
    const page = { current: 1, rowCount: -1 };
    const [general, servers, clients, show]: any[] = await Promise.all([
      this.client.get('/wireguard/general/get'),
      this.client.post('/wireguard/server/search_server', page),
      this.client.post('/wireguard/client/search_client', page),
      this.client.get('/wireguard/service/show').catch(() => null),
    ]);
    const strip = (r: any) => {
      // Never hand private keys to the model.
      const { privkey, psk, ...rest } = r ?? {};
      return rest;
    };
    return {
      enabled: String(general?.general?.enabled ?? '0') === '1',
      instances: (servers?.rows ?? []).map(strip),
      peers: (clients?.rows ?? []).map(strip),
      status: show?.rows ?? show ?? null,
    };
  }
}
