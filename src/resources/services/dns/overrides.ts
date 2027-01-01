// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mathias Rangger

// Unbound host overrides and query forwarding (Services: Unbound DNS:
// Overrides, Query Forwarding). Reads only: unbound/settings/searchHostOverride
// and unbound/settings/searchForward.
import { OPNSenseAPIClient } from '../../../api/client.js';

export interface DnsHostOverride {
  uuid: string;
  enabled: boolean;
  hostname: string;
  domain: string;
  /** Record type: A, AAAA, MX. */
  type: string;
  /** The address (A, AAAA) or the mail host (MX). */
  value: string;
  /** Preference of an MX record. */
  priority?: string;
  /** Further names of the same address (host aliases), each with its domain. */
  aliases?: string[];
  description: string;
}

export interface DnsForward {
  uuid: string;
  enabled: boolean;
  /** Domain the forward applies to; empty: all queries. */
  domain: string;
  server: string;
  port: string;
  /** Host name the server's TLS certificate is checked against. */
  verify: string;
  description: string;
}

/** A search with no matches answers `rows: []`; anything else is not a list of rows. */
function rowsOf(res: unknown): any[] {
  const rows = (res as { rows?: unknown } | null)?.rows;
  return Array.isArray(rows) ? rows : [];
}

export class DnsOverridesResource {
  constructor(private client: OPNSenseAPIClient) {}

  async listHostOverrides(search = ''): Promise<DnsHostOverride[]> {
    const res = await this.client.search('/unbound/settings/searchHostOverride', { current: 1, rowCount: -1, searchPhrase: search });
    return rowsOf(res).map(r => {
      const type = String(r.rr ?? 'A');
      const mx = type === 'MX';
      // OPNsense nests the aliases of a host as child rows; one without a domain of its own takes the host's.
      const aliases = (Array.isArray(r._children) ? r._children : [])
        .map((c: any) => [c.hostname, c.domain || r.domain].filter(Boolean).join('.'))
        .filter(Boolean);
      return {
        uuid: r.uuid,
        enabled: r.enabled === '1',
        hostname: r.hostname ?? '',
        domain: r.domain ?? '',
        type,
        value: (mx ? r.mx : r.server) ?? '',
        ...(mx && r.mxprio ? { priority: String(r.mxprio) } : {}),
        ...(aliases.length ? { aliases } : {}),
        description: r.description ?? '',
      };
    });
  }

  async listForwards(search = ''): Promise<DnsForward[]> {
    const res = await this.client.search('/unbound/settings/searchForward', { current: 1, rowCount: -1, searchPhrase: search });
    return rowsOf(res).map(r => ({
      uuid: r.uuid,
      enabled: r.enabled === '1',
      domain: r.domain ?? '',
      server: r.server ?? '',
      port: r.port ?? '',
      verify: r.verify ?? '',
      description: r.description ?? '',
    }));
  }
}
