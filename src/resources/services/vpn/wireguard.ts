// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// WireGuard (core since OPNsense 24.1; the os-wireguard plugin before that).
// Read-only: instances ("servers"), peers ("clients") and live handshakes.
import { OPNSenseAPIClient, OPNSenseAPIError } from '../../../api/client.js';

export class WireGuardResource {
  constructor(private client: OPNSenseAPIClient) {}

  async overview(): Promise<{ enabled: boolean | 'unknown'; instances: any[]; peers: any[]; status: any; note?: string }> {
    const page = { current: 1, rowCount: -1 };
    let general: any, servers: any, clients: any;
    try {
      [general, servers, clients] = await Promise.all([
        this.client.get('/wireguard/general/get'),
        this.client.post('/wireguard/server/search_server', page),
        this.client.post('/wireguard/client/search_client', page),
      ]);
    } catch (error) {
      // A read-only user has "VPN: WireGuard: Status" only, which shows the tunnels but not
      // the configuration, whose privilege also reads the private keys.
      if (!(error instanceof OPNSenseAPIError && error.statusCode === 403)) throw error;
      const show: any = await this.client.get('/wireguard/service/show');
      return {
        enabled: 'unknown', instances: [], peers: [], status: show?.rows ?? show ?? null,
        note: `Status only: ${error.message}`,
      };
    }
    const show: any = await this.client.get('/wireguard/service/show').catch(() => null);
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
