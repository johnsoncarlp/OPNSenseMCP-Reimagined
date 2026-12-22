// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Firewall interface groups (Firewall: Groups). Read-only.
//
// Groups matter when reading rules: a rule on a single group is evaluated in
// its own tier, after floating rules and before rules on a member interface,
// so knowing which interfaces a group covers is needed to reason about which
// rule wins.
import { OPNSenseAPIClient } from '../../api/client.js';

export interface InterfaceGroup {
  name: string;                                  // e.g. trust_iot; what rules reference
  members: { id: string; name: string }[];       // e.g. { id: 'opt3', name: 'IoT' }
  description: string;
  builtin: boolean;                              // system group (openvpn, wireguard, enc0)
  hiddenFromRules: boolean;                      // "nogroup": no rules tab for this group
  sequence?: number;
  uuid?: string;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class InterfaceGroupResource {
  constructor(private client: OPNSenseAPIClient) {}

  async list(search = ''): Promise<InterfaceGroup[]> {
    const res = await this.client.search<any>('/firewall/group/searchItem', {
      current: 1, rowCount: -1, searchPhrase: search,
    });
    return (Array.isArray(res?.rows) ? res.rows : []).map(InterfaceGroupResource.fromRow);
  }

  static fromRow(r: any): InterfaceGroup {
    const ids = typeof r.members === 'string' && r.members ? r.members.split(',') : [];
    // "%members" carries the descriptions in the same order, ", "-joined.
    const names = typeof r['%members'] === 'string' && r['%members'] ? r['%members'].split(/,\s*/) : [];
    const builtin = !UUID_RE.test(String(r.uuid ?? ''));
    return {
      name: r.ifname,
      members: ids.map((id: string, i: number) => ({ id, name: names.length === ids.length ? names[i] : id })),
      description: r.descr ?? '',
      builtin,
      hiddenFromRules: r.nogroup === '1',
      sequence: r.sequence !== undefined && r.sequence !== '' ? Number(r.sequence) : undefined,
      uuid: builtin ? undefined : r.uuid,
    };
  }
}
