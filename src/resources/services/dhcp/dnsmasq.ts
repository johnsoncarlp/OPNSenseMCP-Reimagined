// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mathias Rangger

// Dnsmasq DHCP ranges (Services: Dnsmasq DNS/DHCP: DHCP ranges, 25.1.6+):
// dnsmasq/settings/searchRange. Reads only. Leases are list_dhcp_leases.
import { OPNSenseAPIClient } from '../../../api/client.js';

export interface DnsmasqRange {
  uuid: string;
  /** Interface the range is served on, by its description; empty: any. */
  interface: string;
  /** First address of an IPv4 range, or the prefix of an IPv6 one. */
  start: string;
  end: string;
  subnetMask?: string;
  /** IPv6 only: `ra-only`, `slaac`, `ra-names`, ... */
  mode?: string;
  /** IPv6 only. */
  prefixLength?: string;
  /** Lease time in seconds, when set. */
  leaseTime?: string;
  domain?: string;
  /** Tag that selects DHCP options for the range. */
  tag?: string;
  description: string;
}

function rowsOf(res: unknown): any[] {
  const rows = (res as { rows?: unknown } | null)?.rows;
  return Array.isArray(rows) ? rows : [];
}

/** The fields that are set: `{}` for an empty one. */
function given<T extends Record<string, string | undefined>>(fields: T): Partial<T> {
  return Object.fromEntries(Object.entries(fields).filter(([, v]) => v !== undefined && v !== '')) as Partial<T>;
}

export class DnsmasqResource {
  constructor(private client: OPNSenseAPIClient) {}

  async listRanges(search = ''): Promise<DnsmasqRange[]> {
    const res = await this.client.search('/dnsmasq/settings/searchRange', { current: 1, rowCount: -1, searchPhrase: search });
    return rowsOf(res).map(r => ({
      uuid: r.uuid,
      interface: r['%interface'] || r.interface || '',
      start: r.start_addr ?? '',
      end: r.end_addr ?? '',
      ...given({
        subnetMask: r.subnet_mask,
        mode: r.mode,
        prefixLength: r.prefix_len,
        leaseTime: r.lease_time,
        domain: r.domain,
        tag: r.set_tag,
      }),
      description: r.description ?? '',
    }));
  }
}
