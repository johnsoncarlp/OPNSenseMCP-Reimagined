// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Carl Johnson

// Firewall categories: labels to group rules, aliases and NAT rules by.
import { OPNSenseAPIClient, isDryRunResponse } from '../../api/client.js';

export interface FirewallCategory {
  uuid: string;
  name: string;
  /** Six hex digits, or '' for the default colour. */
  color: string;
  /** OPNsense removes an automatic category once nothing uses it. */
  automatic: boolean;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class FirewallCategoryResource {
  constructor(private client: OPNSenseAPIClient) {}

  async list(): Promise<FirewallCategory[]> {
    const res = await this.client.search('/firewall/category/search_item', { current: 1, rowCount: -1 });
    if (!Array.isArray(res?.rows)) throw new Error('OPNsense did not return a list of categories');
    return res.rows.map((r: any) => ({
      uuid: String(r.uuid), name: String(r.name ?? ''), color: String(r.color ?? ''), automatic: String(r.auto ?? '0') === '1',
    }));
  }

  async create(name: string, color?: string): Promise<{ uuid: string } | { dryRun: true }> {
    const label = name.trim();
    if (!label) throw new Error('name is required');
    // Rules store categories as a comma-separated list. 25.1 accepts such a name all the same.
    if (label.includes(',')) throw new Error('A category name cannot contain a comma');
    const hex = (color ?? '').trim().replace(/^#/, '').toLowerCase();
    if (hex && !/^[0-9a-f]{6}$/.test(hex)) throw new Error('color must be 6 hex digits, such as 2e7d32');
    const res = await this.client.post('/firewall/category/add_item', { category: { name: label, color: hex, auto: '0' } });
    if (isDryRunResponse(res)) return { dryRun: true };
    if (res?.result !== 'saved' || !res.uuid) throw new Error(`OPNsense did not create the category: ${JSON.stringify(res?.validations ?? res)}`);
    return { uuid: res.uuid };
  }

  /**
   * Delete by UUID or exact name, not while a rule uses it. OPNsense refuses
   * only for rules it finds; 25.1 does not look at rules made through the API.
   */
  async delete(category: string): Promise<FirewallCategory> {
    const all = await this.list();
    const wanted = category.trim();
    const found = UUID_RE.test(wanted)
      ? all.find(c => c.uuid.toLowerCase() === wanted.toLowerCase())
      : all.find(c => c.name === wanted);
    if (!found) throw new Error(`There is no category ${JSON.stringify(wanted)}. Categories: ${all.map(c => c.name).join(', ') || 'none'}`);
    const rules = Object.entries<any>((await this.client.get('/firewall/filter/get'))?.filter?.rules?.rule ?? {})
      .filter(([, r]) => Number(r?.categories?.[found.uuid]?.selected) === 1);
    if (rules.length) {
      throw new Error(`Category "${found.name}" is still used by ${rules.length} rule${rules.length > 1 ? 's' : ''}: ` +
        rules.slice(0, 10).map(([uuid, r]) => r.description || uuid).join(', '));
    }
    const res = await this.client.post(`/firewall/category/del_item/${found.uuid}`);
    if (!isDryRunResponse(res) && res?.result !== 'deleted') throw new Error(`OPNsense did not delete the category: ${JSON.stringify(res)}`);
    return found;
  }
}
