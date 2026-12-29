// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

import { OPNSenseAPIClient, isDryRunResponse, DRY_RUN_UUID } from '../../../api/client.js';
import { logger } from '../../../utils/logger.js';
import { assertApplied } from '../../apply.js';

/**
 * OPNsense API response shapes for Unbound DNSBL / host override data.
 * These mirror the JSON structure returned by the OPNsense REST API.
 */
interface OPNsenseTypeEntry {
  value: string;
  selected: 0 | 1;
}

interface OPNsenseSelectableList {
  value: string;
  selected: 0 | 1;
}

interface OPNsenseDnsblEntry {
  enabled: '0' | '1';
  type: Record<string, OPNsenseTypeEntry>;
  lists: Record<string, OPNsenseSelectableList>;
  blocklists?: Record<string, OPNsenseSelectableList>;
  whitelists?: Record<string, OPNsenseSelectableList>;
  allowlists: Record<string, OPNsenseSelectableList>;
  wildcards: Record<string, OPNsenseSelectableList>;
  address: string;
  nxdomain: '0' | '1';
  cache_ttl: string;
  description: string;
}

interface OPNsenseHostOverride {
  enabled: '0' | '1';
  hostname: string;
  domain: string;
  server: string;
  description: string;
  rr: Record<string, OPNsenseSelectableList>;
}

interface OPNsenseDnsblGetResponse {
  blocklist: OPNsenseDnsblEntry;
}

/**
 * DNS blocklist configuration (individual blocked domain)
 */
export interface DnsBlocklistConfig {
  uuid?: string;
  enabled: boolean;
  host: string;
  description?: string;
}

/**
 * DNSBL subscription blocklist entry (e.g. OISD, Hagezi, Steven Black)
 */
export interface DnsblSubscription {
  uuid: string;
  enabled: boolean;
  selectedLists: string[];
  customLists: string[];
  /** Domains blocked by name in this entry. */
  blockedDomains: string[];
  allowlists: string[];
  wildcards: string[];
  address: string;
  nxdomain: boolean;
  cacheTtl: string;
  description: string;
}

/**
 * Combined DNS blocklist result
 */
export interface DnsBlocklistResult {
  subscriptions: DnsblSubscription[];
  manualBlocks: DnsBlocklistConfig[];
}

/**
 * OPNSense DNS Blocklist Resource for managing Unbound DNS blocklists
 */
export class DnsBlocklistResource {
  constructor(private client: OPNSenseAPIClient) {}

  /** List key -> display name. */
  private static listNames(type: Record<string, OPNsenseTypeEntry> | undefined): Record<string, string> {
    return Object.fromEntries(Object.entries(type ?? {}).map(([key, info]) => [key, info.value || key]));
  }

  /**
   * Extract selected keys from an OPNsense type map (entries where selected === 1).
   */
  private static extractSelectedKeys(typeMap: Record<string, OPNsenseTypeEntry>): string[] {
    const keys: string[] = [];
    for (const [key, entry] of Object.entries(typeMap)) {
      if (entry?.selected === 1) {
        keys.push(key);
      }
    }
    return keys;
  }

  /**
   * Extract selected display names from an OPNsense type map.
   */
  private static extractSelectedNames(typeMap: Record<string, OPNsenseTypeEntry>): string[] {
    const names: string[] = [];
    for (const entry of Object.values(typeMap)) {
      if (entry?.selected === 1) {
        names.push(entry.value || '');
      }
    }
    return names;
  }

  /**
   * Extract non-empty values from an OPNsense selectable list map.
   */
  private static extractListValues(listMap: Record<string, OPNsenseSelectableList>): string[] {
    const values: string[] = [];
    for (const entry of Object.values(listMap)) {
      if (entry?.value) {
        values.push(entry.value);
      }
    }
    return values;
  }

  /**
   * List all DNS blocklist entries (both DNSBL subscriptions and manual blocks)
   */
  async list(): Promise<DnsBlocklistResult> {
    const values = (o?: Record<string, OPNsenseSelectableList>) => o ? DnsBlocklistResource.extractListValues(o) : [];
    try {
      const response = await this.client.getUnboundSettings();

      const subscriptions: DnsblSubscription[] = [];
      const manualBlocks: DnsBlocklistConfig[] = [];

      // Parse DNSBL subscription blocklists (e.g. OISD, Hagezi, Steven Black)
      const dnsblBlocklist = response?.unbound?.dnsbl?.blocklist as
        Record<string, OPNsenseDnsblEntry> | undefined;

      // Before 25.7.8 there is one blocklist, without a UUID: the settings themselves.
      const single = response?.unbound?.dnsbl as OPNsenseDnsblEntry | undefined;
      const entries: Record<string, OPNsenseDnsblEntry> = dnsblBlocklist && typeof dnsblBlocklist === 'object' ? dnsblBlocklist
        : single?.type && (single.enabled === '1' || DnsBlocklistResource.extractSelectedKeys(single.type).length || values(single.blocklists).length) ? { '': single } : {};
      for (const [uuid, entry] of Object.entries(entries)) {
        if (!entry || typeof entry !== 'object') continue;

        subscriptions.push({
          uuid,
          enabled: entry.enabled === '1',
          selectedLists: entry.type
            ? DnsBlocklistResource.extractSelectedNames(entry.type)
            : [],
          customLists: entry.lists
            ? DnsBlocklistResource.extractListValues(entry.lists)
            : [],
          blockedDomains: values(entry.blocklists),
          allowlists: values(entry.allowlists ?? entry.whitelists),
          wildcards: entry.wildcards
            ? DnsBlocklistResource.extractListValues(entry.wildcards)
            : [],
          address: entry.address || '',
          nxdomain: entry.nxdomain === '1',
          cacheTtl: entry.cache_ttl || '',
          description: entry.description || '',
        });
      }

      // Parse manual host override blocks (pointing to 0.0.0.0)
      const hosts = response?.unbound?.hosts?.host as
        Record<string, OPNsenseHostOverride> | undefined;

      if (hosts && typeof hosts === 'object') {
        for (const [uuid, hostData] of Object.entries(hosts)) {
          if (!hostData || typeof hostData !== 'object') continue;
          if (hostData.server === '0.0.0.0') {
            const hostname = hostData.hostname || '';
            manualBlocks.push({
              uuid,
              enabled: hostData.enabled === '1',
              host: hostname ? `${hostname}.${hostData.domain}` : hostData.domain,
              description: hostData.description || '',
            });
          }
        }
      }

      return { subscriptions, manualBlocks };
    } catch (error: any) {
      logger.error('Failed to list DNS blocklist:', error);
      throw new Error(`Failed to list DNS blocklist: ${error.message}`);
    }
  }

  /** `example.com`, or `*.example.com` for all its subdomains: lower case, without a trailing dot. Refuses what is not a domain. */
  private static domainName(domain: string): string {
    // After `*.` one label will do: `*.zip` blocks a whole top-level domain.
    const name = String(domain ?? '').trim().toLowerCase().replace(/\.$/, '');
    const checked = name.startsWith('*.') ? name.replace('*', 'any') : name;
    if (!/^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(checked)) {
      throw new Error(`Not a domain name: "${domain}"`);
    }
    return name;
  }

  /** The entries for exactly this name, also those that versions up to 1.4.2 saved as `@.example.com`. */
  private static entriesFor(blocks: DnsBlocklistConfig[], name: string): DnsBlocklistConfig[] {
    return blocks.filter(b => [name, `@.${name}`].includes(b.host.toLowerCase()));
  }

  /** Save one block, without applying it. */
  private async saveBlock(domain: string, blocks: DnsBlocklistConfig[], description?: string): Promise<{ uuid: string }> {
    const name = DnsBlocklistResource.domainName(domain);
    const labels = name.split('.');
    // OPNsense writes `hostname.domain` to Unbound, and only the domain when
    // the hostname is empty. `@` is no special name there: it blocked nothing.
    const where = labels.length === 2 ? { hostname: '', domain: name } : { hostname: labels[0], domain: labels.slice(1).join('.') };

    const existing = DnsBlocklistResource.entriesFor(blocks, name);
    const same = existing.find(b => b.host.toLowerCase() === name) ?? existing[0];
    if (same?.uuid) {
      if (same.enabled && same.host.toLowerCase() === name) return { uuid: same.uuid };
      const response = await this.client.setUnboundHost(same.uuid, { enabled: '1', ...where });
      if (response?.result !== 'saved' && !isDryRunResponse(response)) {
        throw new Error(`OPNsense refused it: ${JSON.stringify(response?.validations ?? response)}`);
      }
      return { uuid: same.uuid };
    }

    const response = await this.client.addUnboundHost({
      enabled: '1', ...where, rr: 'A', server: '0.0.0.0', description: description || `Blocked: ${name}`,
    });
    if (isDryRunResponse(response)) return { uuid: DRY_RUN_UUID };
    if (!response?.uuid) throw new Error(`OPNsense refused it: ${JSON.stringify(response?.validations ?? response)}`);
    return { uuid: response.uuid };
  }

  /**
   * Add a domain to the blocklist
   */
  async blockDomain(domain: string, description?: string): Promise<{ uuid: string }> {
    try {
      const { uuid } = await this.saveBlock(domain, (await this.list()).manualBlocks, description);
      // Also when it was there already: an earlier attempt may have been saved but not applied.
      await this.applyChanges();
      return { uuid };
    } catch (error: any) {
      logger.error('Failed to block domain:', error);
      throw new Error(`Failed to block domain: ${error.message}`);
    }
  }

  /**
   * Remove a domain from the blocklist
   */
  async unblockDomain(domain: string): Promise<void> {
    try {
      const name = DnsBlocklistResource.domainName(domain);
      const entries = DnsBlocklistResource.entriesFor((await this.list()).manualBlocks, name);
      if (!entries.length) {
        throw new Error(`Domain ${name} not found in blocklist`);
      }
      for (const entry of entries) {
        const response = await this.client.delUnboundHost(entry.uuid as string);
        if (response?.result !== 'deleted' && !isDryRunResponse(response)) {
          throw new Error(`OPNsense did not delete the entry: ${JSON.stringify(response)}`);
        }
      }
      await this.applyChanges();
    } catch (error: any) {
      logger.error('Failed to unblock domain:', error);
      throw new Error(`Failed to unblock domain: ${error.message}`);
    }
  }

  /**
   * Block multiple domains at once: saved one by one, applied once.
   */
  async blockMultipleDomains(domains: string[], description?: string): Promise<{ blocked: string[], failed: string[] }> {
    const blocked: string[] = [];
    const failed: string[] = [];
    const { manualBlocks } = await this.list();

    for (const domain of domains) {
      try {
        const { uuid } = await this.saveBlock(domain, manualBlocks, description);
        // The same name again in this call must not become a second entry.
        const host = DnsBlocklistResource.domainName(domain);
        manualBlocks.unshift({ uuid, enabled: true, host, description: description ?? '' });
        blocked.push(domain);
      } catch (error) {
        logger.error(`Failed to block ${domain}:`, error);
        failed.push(domain);
      }
    }

    if (blocked.length) await this.applyChanges();
    return { blocked, failed };
  }

  /**
   * Block common adult content domains
   */
  async blockAdultContent(): Promise<{ blocked: string[], failed: string[] }> {
    const adultDomains = [
      'pornhub.com',
      'www.pornhub.com',
      'xvideos.com',
      'www.xvideos.com',
      'xhamster.com',
      'www.xhamster.com',
      'xnxx.com',
      'www.xnxx.com',
      'redtube.com',
      'www.redtube.com',
      'youporn.com',
      'www.youporn.com'
    ];

    return this.blockMultipleDomains(adultDomains, 'Adult Content Block');
  }

  /**
   * Block common malware domains (example list)
   */
  async blockMalware(): Promise<{ blocked: string[], failed: string[] }> {
    const malwareDomains = [
      'malware-test.com',
      'phishing-test.com',
    ];

    return this.blockMultipleDomains(malwareDomains, 'Malware Block');
  }

  /**
   * Toggle a blocklist entry
   */
  async toggleBlocklistEntry(uuid: string): Promise<void> {
    try {
      const entry = (await this.list()).manualBlocks.find(b => b.uuid === uuid);
      if (!entry) {
        throw new Error(`no blocked domain has the UUID ${uuid} (list_dns_blocklist, manualBlocks)`);
      }

      const response = await this.client.setUnboundHost(uuid, { enabled: entry.enabled ? '0' : '1' });
      if (response?.result !== 'saved' && !isDryRunResponse(response)) {
        throw new Error(JSON.stringify(response?.validations ?? response));
      }
      await this.applyChanges();
    } catch (error: any) {
      logger.error('Failed to toggle blocklist entry:', error);
      throw new Error(`Failed to toggle blocklist entry: ${error.message}`);
    }
  }

  /**
   * Search blocklist entries (searches both subscriptions and manual blocks)
   */
  async searchBlocklist(pattern: string): Promise<DnsBlocklistResult> {
    const result = await this.list();
    const searchLower = pattern.toLowerCase();

    const subscriptions = result.subscriptions.filter(entry =>
      entry.selectedLists.some(l => l.toLowerCase().includes(searchLower)) ||
      entry.description.toLowerCase().includes(searchLower)
    );

    const manualBlocks = result.manualBlocks.filter(entry =>
      entry.host.toLowerCase().includes(searchLower) ||
      (entry.description && entry.description.toLowerCase().includes(searchLower))
    );

    return { subscriptions, manualBlocks };
  }

  /**
   * Get available DNSBL list types from the API.
   * Returns a map of list key to display name (e.g. { atf: "Abuse.ch - ThreatFox IOC database", ... })
   */
  async getAvailableDnsblLists(): Promise<Record<string, string>> {
    const dnsbl = (await this.client.getUnboundSettings())?.unbound?.dnsbl;
    // Before 25.7.8 the choices are in the settings. Since then every blocklist
    // has them, and so has the empty form for a new one: there may be none yet.
    const type = dnsbl?.type
      ?? (Object.values(dnsbl?.blocklist ?? {})[0] as OPNsenseDnsblEntry | undefined)?.type
      ?? ((await this.client.get('/unbound/settings/getDnsbl')) as OPNsenseDnsblGetResponse | undefined)?.blocklist?.type;
    if (!type || typeof type !== 'object') throw new Error('OPNsense did not return the lists it offers');

    return DnsBlocklistResource.listNames(type);
  }

  /**
   * Add a DNSBL subscription list to an existing entry, or create a new entry.
   * @param listKey - The list key (e.g. "atf", "oisd1", "hgz003")
   * @param targetUuid - Optional UUID of existing entry to modify. If omitted, creates a new entry.
   */
  async addDnsblSubscription(listKey: string, targetUuid?: string, description?: string): Promise<{ uuid: string; selectedLists: string[] }> {
    const available = await this.getAvailableDnsblLists();
    if (!available[listKey]) {
      const validKeys = Object.entries(available)
        .map(([k, v]) => `  ${k}: ${v}`)
        .join('\n');
      throw new Error(`Unknown DNSBL list key "${listKey}". Valid keys:\n${validKeys}`);
    }

    if (targetUuid) {
      const current = await this.client.getDnsbl(targetUuid) as OPNsenseDnsblGetResponse | undefined;
      if (!current?.blocklist) {
        throw new Error(`DNSBL entry ${targetUuid} not found`);
      }

      const currentTypes = DnsBlocklistResource.extractSelectedKeys(current.blocklist.type);

      if (currentTypes.includes(listKey)) {
        throw new Error(`List "${available[listKey]}" is already active on this entry`);
      }

      currentTypes.push(listKey);
      const response = await this.client.setDnsbl(targetUuid, {
        enabled: current.blocklist.enabled || '1',
        type: currentTypes.join(','),
      });

      if (response?.result !== 'saved' && !isDryRunResponse(response)) {
        throw new Error('API returned unexpected result: ' + JSON.stringify(response));
      }

      await this.rebuildBlocklists();
      return {
        uuid: targetUuid,
        selectedLists: currentTypes.map(k => available[k] || k),
      };
    } else {
      const response = await this.client.addDnsbl({
        enabled: '1',
        type: listKey,
        // OPNsense requires a description.
        description: description || available[listKey],
      });

      if (isDryRunResponse(response)) return { uuid: DRY_RUN_UUID, selectedLists: [available[listKey]] };
      if (!response?.uuid) {
        throw new Error('Failed to create DNSBL entry: ' + JSON.stringify(response));
      }

      await this.rebuildBlocklists();
      return {
        uuid: response.uuid,
        selectedLists: [available[listKey]],
      };
    }
  }

  /**
   * Remove a DNSBL subscription list from an entry.
   * If the entry has only one list, deletes the entire entry.
   * @param listKey - The list key to remove (e.g. "atf", "oisd1")
   * @param targetUuid - UUID of the DNSBL entry to modify.
   */
  async removeDnsblSubscription(listKey: string, targetUuid: string): Promise<{ deleted: boolean; remainingLists: string[] }> {
    const current = await this.client.getDnsbl(targetUuid) as OPNsenseDnsblGetResponse | undefined;
    if (!current?.blocklist) {
      throw new Error(`DNSBL entry ${targetUuid} not found`);
    }

    const available = DnsBlocklistResource.listNames(current.blocklist.type);
    const currentTypes = DnsBlocklistResource.extractSelectedKeys(current.blocklist.type);

    if (!currentTypes.includes(listKey)) {
      throw new Error(`List "${available[listKey] || listKey}" is not active on this entry`);
    }

    const remaining = currentTypes.filter(k => k !== listKey);

    if (remaining.length === 0) {
      const response = await this.client.delDnsbl(targetUuid);
      if (response?.result !== 'deleted' && !isDryRunResponse(response)) {
        throw new Error('Failed to delete DNSBL entry: ' + JSON.stringify(response));
      }
      await this.rebuildBlocklists();
      return { deleted: true, remainingLists: [] };
    } else {
      const response = await this.client.setDnsbl(targetUuid, {
        enabled: current.blocklist.enabled || '1',
        type: remaining.join(','),
      });
      if (response?.result !== 'saved' && !isDryRunResponse(response)) {
        throw new Error('Failed to update DNSBL entry: ' + JSON.stringify(response));
      }
      await this.rebuildBlocklists();
      return {
        deleted: false,
        remainingLists: remaining.map(k => available[k] || k),
      };
    }
  }

  /**
   * Update a DNSBL subscription entry (replace all selected lists, enable/disable, change settings).
   */
  async updateDnsblSubscription(
    targetUuid: string,
    options: { listKeys?: string[]; enabled?: boolean; description?: string }
  ): Promise<{ uuid: string; selectedLists: string[] }> {
    const current = await this.client.getDnsbl(targetUuid) as OPNsenseDnsblGetResponse | undefined;
    if (!current?.blocklist) {
      throw new Error(`DNSBL entry ${targetUuid} not found`);
    }

    const available = DnsBlocklistResource.listNames(current.blocklist.type);
    const update: Record<string, unknown> = {};

    if (options.listKeys !== undefined) {
      for (const key of options.listKeys) {
        if (!available[key]) {
          throw new Error(`Unknown DNSBL list key "${key}"`);
        }
      }
      if (options.listKeys.length === 0) {
        throw new Error('Cannot set empty list — use remove to delete the entry instead');
      }
      update.type = options.listKeys.join(',');
    }

    if (options.enabled !== undefined) {
      update.enabled = options.enabled ? '1' : '0';
    }

    if (options.description !== undefined) {
      update.description = options.description;
    }

    if (Object.keys(update).length === 0) {
      throw new Error('No update options provided');
    }

    const response = await this.client.setDnsbl(targetUuid, update);
    if (response?.result !== 'saved' && !isDryRunResponse(response)) {
      throw new Error('Failed to update DNSBL entry: ' + JSON.stringify(response));
    }

    await this.rebuildBlocklists();

    const updated = await this.client.getDnsbl(targetUuid) as OPNsenseDnsblGetResponse;
    const selectedLists = updated?.blocklist?.type
      ? DnsBlocklistResource.extractSelectedKeys(updated.blocklist.type).map(k => available[k] || k)
      : [];

    return { uuid: targetUuid, selectedLists };
  }

  /**
   * Apply DNS configuration changes
   */
  private async applyChanges(): Promise<void> {
    try {
      assertApplied(await this.client.applyUnboundChanges(), 'The change');
    } catch (error: any) {
      logger.error('Failed to apply DNS changes:', error);
      throw new Error(`Failed to apply DNS changes: ${error.message}`);
    }
  }

  /** Rebuild the blocklists, as Apply on the Blocklist page does. A restart of Unbound alone keeps the old ones. */
  private async rebuildBlocklists(): Promise<void> {
    assertApplied(await this.client.post('/unbound/service/dnsbl', {}), 'The blocklist');
  }

  /**
   * Create predefined blocklist categories
   */
  async applyBlocklistCategory(category: 'adult' | 'malware' | 'ads' | 'social'): Promise<{ blocked: string[], failed: string[] }> {
    switch (category) {
      case 'adult':
        return this.blockAdultContent();

      case 'malware':
        return this.blockMalware();

      case 'ads': {
        const adDomains = [
          'doubleclick.net',
          'googleadservices.com',
          'googlesyndication.com',
          'adnxs.com',
          'amazon-adsystem.com'
        ];
        return this.blockMultipleDomains(adDomains, 'Ad Block');
      }

      case 'social': {
        const socialDomains = [
          'facebook.com',
          'www.facebook.com',
          'instagram.com',
          'www.instagram.com',
          'twitter.com',
          'www.twitter.com',
          'tiktok.com',
          'www.tiktok.com'
        ];
        return this.blockMultipleDomains(socialDomains, 'Social Media Block');
      }

      default:
        throw new Error(`Unknown category: ${category}`);
    }
  }
}

// Export for both TypeScript and JavaScript usage
export default DnsBlocklistResource;
