// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// VLAN Resource Implementation
import { OPNSenseAPIClient, isDryRunResponse, DRY_RUN_UUID } from '../api/client.js';
import { assertApplied } from './apply.js';

export interface VlanConfig {
  uuid?: string;
  if: string;           // Interface (e.g., 'igc3')
  tag: string;          // VLAN tag (e.g., '120')
  descr?: string;       // Description
  pcp?: string;         // Priority Code Point (default '0')
  proto?: string;       // Protocol (default '')
  vlanif?: string;      // Generated VLAN interface name
}

export class VlanResource {
  private client: OPNSenseAPIClient;

  constructor(client: OPNSenseAPIClient) {
    this.client = client;
  }

  /**
   * List all VLANs
   */
  async list(): Promise<VlanConfig[]> {
    const response = await this.client.searchVlans();
    return response.rows || [];
  }

  /**
   * Get a specific VLAN by UUID
   */
  async get(uuid: string): Promise<VlanConfig | null> {
    const settings = await this.client.getVlanSettings();
    if (settings?.vlan?.vlan?.[uuid]) {
      return { uuid, ...settings.vlan.vlan[uuid] };
    }
    return null;
  }

  /** The device of a VLAN's parent: rows show it as `igc1 (00:00:5e:00:53:01) [LAN]`. */
  private static parentOf(vlan: VlanConfig): string {
    return String(vlan.if ?? '').split(' ')[0];
  }

  /**
   * Find a VLAN by tag, and by its parent interface when the tag is used on
   * several: it is unique per parent only.
   */
  async findByTag(tag: string, parent?: string): Promise<VlanConfig | null> {
    const hits = (await this.list()).filter(v => String(v.tag) === String(tag) && (!parent || VlanResource.parentOf(v) === parent));
    if (hits.length > 1) {
      throw new Error(`VLAN ${tag} exists on several interfaces: ${hits.map(VlanResource.parentOf).join(', ')}. Name the one you mean in "interface".`);
    }
    return hits[0] ?? null;
  }

  /**
   * Create a new VLAN
   */
  async create(config: VlanConfig): Promise<{ uuid: string; success: boolean }> {
    // The tag is unique per parent interface.
    const existing = await this.findByTag(config.tag, config.if);
    if (existing) {
      throw new Error(`VLAN ${config.tag} already exists on ${config.if} with UUID ${existing.uuid}`);
    }

    // Prepare VLAN data
    const vlanData = {
      if: config.if,
      tag: config.tag,
      descr: config.descr || '',
      pcp: config.pcp || '0',
      proto: config.proto || ''
    };

    // Add the VLAN
    const response = await this.client.addVlan(vlanData);
    if (isDryRunResponse(response)) return { uuid: DRY_RUN_UUID, success: true };

    if (response.uuid) {
      // Apply changes
      await this.apply();
      return { uuid: response.uuid, success: true };
    }

    throw new Error(`Failed to create VLAN: ${JSON.stringify(response?.validations ?? response)}`);
  }

  /**
   * Update a VLAN
   */
  async update(uuid: string, config: Partial<VlanConfig>): Promise<boolean> {
    const existing: any = await this.get(uuid);
    if (!existing) {
      throw new Error(`VLAN ${uuid} not found`);
    }

    // OPNsense derives the device name from the posted `if`, `tag` and
    // `vlanif`, so these go along with every change. The form holds
    // selections as options: send the selected key.
    const selected = (field: any) => (field && typeof field === 'object'
      ? Object.keys(field).find(k => Number(field[k]?.selected) === 1) ?? '' : String(field ?? ''));
    const { uuid: _uuid, ...changes } = config;
    const response = await this.client.setVlan(uuid, {
      if: selected(existing.if), tag: String(existing.tag), vlanif: String(existing.vlanif ?? ''), ...changes,
    });
    if (response?.result !== 'saved' && !isDryRunResponse(response)) {
      throw new Error(`OPNsense refused the change: ${JSON.stringify(response?.validations ?? response)}`);
    }
    await this.apply();
    return true;
  }

  /**
   * Delete a VLAN
   */
  async delete(uuid: string): Promise<boolean> {
    const response = await this.client.delVlan(uuid);
    if (response?.result !== 'deleted' && !isDryRunResponse(response)) {
      throw new Error(`OPNsense did not delete the VLAN: ${JSON.stringify(response?.validations ?? response)}`);
    }
    await this.apply();
    return true;
  }

  /**
   * Delete VLAN by tag
   */
  async deleteByTag(tag: string, parent?: string): Promise<boolean> {
    const vlan = await this.findByTag(tag, parent);
    if (!vlan || !vlan.uuid) {
      throw new Error(`VLAN ${tag} not found${parent ? ` on ${parent}` : ''}`);
    }
    return this.delete(vlan.uuid);
  }

  private async apply(): Promise<void> {
    assertApplied(await this.client.applyVlanChanges(), 'The VLAN change');
  }

  /**
   * Get available interfaces for VLAN creation
   */
  async getAvailableInterfaces(): Promise<any> {
    // The choices for a new VLAN's parent: there without any VLAN too.
    const choices = (await this.client.get('/interfaces/vlan_settings/getItem'))?.vlan?.if;
    if (!choices || typeof choices !== 'object') throw new Error('OPNsense did not return its interfaces');
    return Object.fromEntries(Object.entries<any>(choices).map(([device, o]) => [device, { value: o?.value ?? device }]));
  }
}

export default VlanResource;
