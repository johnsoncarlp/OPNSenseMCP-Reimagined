// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mathias Rangger

// Dynamic DNS accounts (Services: Dynamic DNS; os-ddclient, or os-dyndns from
// 27.1): dyndns/accounts/searchItem. Reads only.
//
// The list answers every field of an account, the password included. Only the
// fields below are passed on: never the user name, password or resource id.
import { OPNSenseAPIClient } from '../../../api/client.js';

export interface DdnsAccount {
  uuid: string;
  enabled: boolean;
  /** Provider, e.g. `cloudflare`, or `custom`. */
  service: string;
  description: string;
  hostnames: string[];
  /** Interface whose address is sent; empty when the address is looked up with a check IP service. */
  interface: string;
  /** Address the last update sent. */
  currentIp: string;
  /** When the last update was made, as OPNsense prints it. */
  updated: string;
}

function rowsOf(res: unknown): any[] {
  const rows = (res as { rows?: unknown } | null)?.rows;
  return Array.isArray(rows) ? rows : [];
}

export class DdnsResource {
  constructor(private client: OPNSenseAPIClient) {}

  async listAccounts(search = ''): Promise<DdnsAccount[]> {
    const res = await this.client.search('/dyndns/accounts/searchItem', { current: 1, rowCount: -1, searchPhrase: search });
    return rowsOf(res).map(r => ({
      uuid: r.uuid,
      enabled: r.enabled === '1',
      service: r.service ?? '',
      description: r.description ?? '',
      hostnames: String(r.hostnames ?? '').split(',').map(h => h.trim()).filter(Boolean),
      interface: r['%interface'] || r.interface || '',
      currentIp: r.current_ip ?? '',
      updated: r.current_mtime ?? '',
    }));
  }
}
