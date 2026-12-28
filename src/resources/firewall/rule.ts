// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Firewall Rule Resource Implementation
import { OPNSenseAPIClient, isDryRunResponse } from '../../api/client.js';
import { customInterfaceNames, mapProtocol } from '../../utils/interface-mapper.js';
import { logger } from '../../utils/logger.js';
import { isRightBefore, planMove, withChanges, type PlacedRule } from './rule-move.js';
import { tierOf, type RuleTier } from './rule-order.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The choices of a list field as getRule returns them: identifier -> { value: description }. */
type Options = Record<string, { value?: unknown; selected?: unknown }>;

/** The identifier of the choice that `name` means, by identifier or description. */
export function choose(kind: string, name: string, options: Options): string {
  if (Object.hasOwn(options, name)) return name;
  const same = (a: unknown) => String(a ?? '').trim().toLowerCase() === name.toLowerCase();
  const hits = Object.keys(options).filter(k => same(k) || same(options[k]?.value));
  if (hits.length === 1) return hits[0];
  const known = Object.entries(options).map(([k, o]) => UUID_RE.test(k) ? String(o?.value) : `${k} (${o?.value})`).join(', ') || 'none';
  throw new Error(`${hits.length ? `More than one ${kind} is called` : `There is no ${kind}`} ${JSON.stringify(name)}. Known: ${known}`);
}

const split = (list: string): string[] => list.split(',').map(x => x.trim()).filter(Boolean);

/** Where a rule is evaluated. */
export interface RulePlace { tier: RuleTier; sequence: string; interfaces: string[] }

/** Refuse anything but a UUID before it is put into an API path. */
function requireUuid(uuid: string): void {
  if (typeof uuid !== 'string' || !UUID_RE.test(uuid)) {
    throw new Error(`Not a firewall rule UUID: ${JSON.stringify(uuid)}`);
  }
}

export interface FirewallRule {
  uuid?: string;
  enabled: string;              // '0' or '1'
  sequence?: string;            // Rule order/priority
  action: string;               // 'pass', 'block', 'reject'
  quick?: string;               // '0' or '1' - stop processing after match
  interface: string;            // Interface names, comma-separated; '' for a floating rule on every interface
  direction: string;            // 'in' or 'out'; 'any' from 26.1 on
  ipprotocol: string;           // 'inet' (IPv4), 'inet6' (IPv6), or 'inet46' (both)
  protocol: string;             // 'any', 'tcp', 'udp', 'icmp', etc.
  source_net: string;           // Source address/network or alias
  source_not?: string;          // '0' or '1' - invert the source match (NOT source_net)
  source_port?: string;         // Source port or port range
  destination_net: string;      // Destination address/network or alias  
  destination_not?: string;     // '0' or '1' - invert the destination match (NOT destination_net)
  destination_port?: string;    // Destination port or port range
  gateway?: string;             // Optional gateway for policy routing
  log?: string;                 // '0' or '1' - log packets matching this rule
  description?: string;         // Rule description
  category?: string;            // Names of its categories, as list() shows them
  categories?: string;          // Categories to set: names or UUIDs, comma-separated
}

export class FirewallRuleResource {
  private client: OPNSenseAPIClient;
  private rulesCache: Map<string, FirewallRule> = new Map();
  private debugMode: boolean = process.env.MCP_DEBUG === 'true' || process.env.DEBUG_FIREWALL === 'true';

  constructor(client: OPNSenseAPIClient) {
    this.client = client;
  }

  /**
   * List all firewall rules
   * Uses getAllRules() for API/automation rules and falls back to searchRule
   * to ensure GUI-configured rules are also returned (OPNsense 25.7+ compatibility)
   */
  async list(): Promise<FirewallRule[]> {
    if (this.debugMode) {
      logger.debug('[FirewallRuleResource] Starting list() operation');
    }

    try {
      // Fetch automation/API rules
      const allRules = await this.getAllRules();

      if (this.debugMode) {
        logger.debug(`[FirewallRuleResource] getAllRules() returned ${allRules.length} rules`);
      }

      // filter/get lists automation rules only; searchRule may know others.
      if (allRules.length === 0) {
        if (this.debugMode) {
          logger.debug('[FirewallRuleResource] No automation rules found, trying searchRule');
        }
        // filter/get answered and has no rules, so a failing
        // searchRule changes nothing: the answer is still "no rules".
        const found = await this.searchAllRules().catch(() => [] as FirewallRule[]);
        if (found.length > 0) {
          if (this.debugMode) {
            logger.debug(`[FirewallRuleResource] searchRule has ${found.length} rules`);
          }
          return found;
        }
      }

      // Update cache with fetched rules
      allRules.forEach(rule => {
        if (rule.uuid) {
          this.rulesCache.set(rule.uuid, rule);
        }
      });

      // Sort rules by sequence if available
      allRules.sort((a, b) => {
        const seqA = parseInt(a.sequence || '0', 10);
        const seqB = parseInt(b.sequence || '0', 10);
        return seqA - seqB;
      });

      return allRules;
    } catch (error) {
      // The primary endpoint failed (no privilege, timeout, or a release
      // without it). Try searchRule; if it fails too, report the
      // original error. Never answer with an empty list or a stale cache:
      // "no rules" is a statement about the firewall.
      logger.warn('Listing firewall rules via filter/get failed; trying searchRule:', error);
      try {
        const found = await this.searchAllRules();
        // An empty answer after filter/get failed is not "no rules":
        // the endpoint that knows was not readable.
        if (found.length === 0) throw error;
        return found;
      } catch (searchError) {
        logger.debug('[FirewallRuleResource] searchRule failed too:', searchError);
        throw error;
      }
    }
  }

  /**
   * Get a specific firewall rule by UUID
   */
  async get(uuid: string): Promise<FirewallRule | null> {
    requireUuid(uuid);
    if (this.debugMode) {
      logger.debug(`[FirewallRuleResource] Getting rule ${uuid}`);
    }
    
    // Errors (no privilege, timeout) propagate: they are not "not found".
    const response = await this.client.get(`/firewall/filter/getRule/${uuid}`);
    if (response?.rule) {
      if (this.debugMode) {
        logger.debug(`[FirewallRuleResource] Rule ${uuid} found:`, response.rule);
      }
      return { uuid, ...response.rule };
    }
    
    if (this.debugMode) {
      logger.debug(`[FirewallRuleResource] Rule ${uuid} not found`);
    }
    return null;
  }

  /**
   * Get all firewall rules using the get endpoint
   * This is the PRIMARY method that reliably fetches ALL rules including API-created ones
   */
  async getAllRules(): Promise<FirewallRule[]> {
    if (this.debugMode) {
      logger.debug('[FirewallRuleResource] Fetching all rules via /firewall/filter/get');
    }
    
    // Errors propagate; list() decides what to do with them.
    const response = await this.client.get('/firewall/filter/get');
    
    if (this.debugMode) {
      logger.debug('[FirewallRuleResource] /firewall/filter/get response structure:', {
        hasFilter: !!response?.filter,
        hasRules: !!response?.filter?.rules,
        hasRulesRule: !!response?.filter?.rules?.rule,
        rulesType: typeof response?.filter?.rules,
        rulesRuleType: typeof response?.filter?.rules?.rule
      });
    }
    
    // The rules are stored at filter.rules.rule as an object with UUID keys
    if (response?.filter?.rules?.rule) {
      const rulesObj = response.filter.rules.rule;
      
      // Convert object with UUIDs as keys to array
      if (typeof rulesObj === 'object' && !Array.isArray(rulesObj)) {
        const rulesArray = Object.entries(rulesObj).map(([uuid, rule]: [string, any]) => {
          // Extract simplified rule data from the complex structure
          return {
            uuid,
            enabled: rule.enabled || '0',
            sequence: rule.sequence,
            action: this.extractSelectedValue(rule.action) || 'block',
            quick: rule.quick || '1',
            interface: this.selectedKeys(rule.interface).join(','),
            direction: this.extractSelectedValue(rule.direction) || 'in',
            ipprotocol: this.extractSelectedValue(rule.ipprotocol) || 'inet',
            protocol: this.extractSelectedValue(rule.protocol) || 'any',
            source_net: rule.source_net || 'any',
            source_not: rule.source_not || '0',
            source_port: rule.source_port || '',
            destination_net: rule.destination_net || 'any',
            destination_not: rule.destination_not || '0',
            destination_port: rule.destination_port || '',
            gateway: this.extractSelectedValue(rule.gateway) || '',
            log: rule.log || '0',
            description: rule.description || '',
            category: this.selectedKeys(rule.categories).map(k => rule.categories[k]?.value ?? k).join(',')
          };
        });
        
        if (this.debugMode) {
          logger.debug(`[FirewallRuleResource] Converted ${rulesArray.length} rules from filter.rules.rule`);
        }
        
        return rulesArray;
      }
      
      // If already an array (unlikely), return it
      if (Array.isArray(rulesObj)) {
        if (this.debugMode) {
          logger.debug(`[FirewallRuleResource] Rules already in array format: ${rulesObj.length} rules`);
        }
        return rulesObj;
      }
    }
    
    // Fallback: check if rules are at filter.rules directly
    if (response?.filter?.rules && typeof response.filter.rules === 'object') {
      const rules = response.filter.rules;
      
      // Skip if it only contains 'rule' key (already handled above)
      if (Object.keys(rules).length === 1 && rules.rule) {
        return [];
      }
      
      // Convert object with UUIDs as keys to array
      const rulesArray = Object.entries(rules)
        .filter(([key]) => key.match(/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i))
        .map(([uuid, rule]: [string, any]) => ({
          uuid,
          ...rule
        }));
      
      if (rulesArray.length > 0) {
        if (this.debugMode) {
          logger.debug(`[FirewallRuleResource] Found ${rulesArray.length} rules at filter.rules`);
        }
        return rulesArray;
      }
    }

    return [];
  }

  /**
   * All rules from searchRule, for when filter/get fails or has none.
   * (filter_util/rule_stats is no source of rules: it has counters only.)
   */
  private async searchAllRules(): Promise<FirewallRule[]> {
    const rules: FirewallRule[] = [];
    const searchResponse = await this.client.search('/firewall/filter/searchRule', {
      current: 1,
      rowCount: 10000,
      searchPhrase: ''
    });

    if (searchResponse?.rows && Array.isArray(searchResponse.rows)) {
      for (const row of searchResponse.rows) {
        rules.push({
          uuid: row.uuid || `search-${rules.length}`,
          enabled: row.enabled || '1',
          sequence: row.sequence || String(rules.length),
          action: row.action || 'pass',
          quick: row.quick || '1',
          interface: row.interface || '',
          direction: row.direction || 'in',
          ipprotocol: row.ipprotocol || 'inet',
          protocol: row.protocol || 'any',
          source_net: row.source_net || 'any',
          source_not: row.source_not || '0',
          source_port: row.source_port || '',
          destination_net: row.destination_net || 'any',
          destination_not: row.destination_not || '0',
          destination_port: row.destination_port || '',
          gateway: row.gateway || '',
          log: row.log || '0',
          description: row.description || '',
          category: row.category || ''
        });
      }
    }

    if (this.debugMode) {
      logger.debug(`[FirewallRuleResource] searchRule: found ${rules.length} total`);
    }

    return rules;
  }

  /**
   * Helper to extract selected value from OPNsense option objects
   */
  private extractSelectedValue(optionObj: any): string {
    if (!optionObj || typeof optionObj !== 'object') {
      return optionObj || '';
    }
    
    // Find the selected option
    for (const [key, value] of Object.entries(optionObj)) {
      if (value && typeof value === 'object' && (value as any).selected === 1) {
        return key;
      }
    }
    
    return '';
  }

  /** Every selected identifier of a list field that can have several. */
  private selectedKeys(options: any): string[] {
    if (typeof options === 'string') return split(options);
    if (!options || typeof options !== 'object' || Array.isArray(options)) return [];
    return Object.keys(options).filter(k => k && Number(options[k]?.selected) === 1);
  }

  /**
   * Find rules by description
   */
  async findByDescription(description: string): Promise<FirewallRule[]> {
    const rules = await this.list();
    return rules.filter(r => 
      r.description?.toLowerCase().includes(description.toLowerCase())
    );
  }

  /**
   * Turn the names of interfaces and categories into what OPNsense stores,
   * refusing unknown ones. If the choices cannot be read, the names go out as
   * they are and OPNsense checks them.
   */
  private async resolveNames<T extends Partial<FirewallRule>>(rule: T): Promise<T> {
    if (!rule.interface && !rule.categories) return rule;
    let form: any;
    try {
      form = (await this.client.get('/firewall/filter/getRule'))?.rule;
    } catch (error) {
      logger.warn('Could not read the interfaces and categories a rule can have:', error);
    }
    const out = { ...rule };
    if (rule.interface) {
      const options = form?.interface;
      const custom = customInterfaceNames();
      const names = split(rule.interface).map(n => custom[n] ?? custom[n.toLowerCase()] ?? n);
      out.interface = [...new Set(options && Object.keys(options).length ? names.map(n => choose('interface', n, options)) : names)].join(',');
    }
    // Without any category OPNsense returns an empty list here, not an object.
    if (rule.categories && form) {
      const options = form.categories && !Array.isArray(form.categories) ? form.categories : {};
      out.categories = [...new Set(split(rule.categories).map(n => choose('category', n, options)))].join(',');
    }
    return out;
  }

  /**
   * Create a new firewall rule
   */
  async create(rule: FirewallRule): Promise<{ uuid: string; success: boolean }> {
    if (this.debugMode) {
      logger.debug('[FirewallRuleResource] Creating rule:', rule);
    }
    
    const mappedRule = await this.resolveNames(rule);
    mappedRule.protocol = mapProtocol(rule.protocol);

    // Validate rule
    const errors = this.validateRule(mappedRule);
    if (errors.length > 0) {
      throw new Error(`Invalid rule: ${errors.join(', ')}`);
    }

    // Prepare rule data with defaults
    const ruleData: FirewallRule = {
      enabled: mappedRule.enabled || '1',
      action: mappedRule.action,
      quick: mappedRule.quick || '1',
      interface: mappedRule.interface,
      direction: mappedRule.direction,
      ipprotocol: mappedRule.ipprotocol || 'inet',
      protocol: mappedRule.protocol,
      source_net: mappedRule.source_net,
      source_not: mappedRule.source_not || '0',
      source_port: mappedRule.source_port || '',
      destination_net: mappedRule.destination_net,
      destination_not: mappedRule.destination_not || '0',
      destination_port: mappedRule.destination_port || '',
      gateway: mappedRule.gateway || '',
      log: mappedRule.log || '0',
      description: mappedRule.description || '',
      categories: mappedRule.categories || ''
    };
    // Left out, OPNsense puts the rule at the end of its tier.
    if (mappedRule.sequence) ruleData.sequence = mappedRule.sequence;

    // Add the rule
    if (this.debugMode) {
      logger.debug('[FirewallRuleResource] Sending addRule request:', { rule: ruleData });
    }
    
    const response = await this.client.post('/firewall/filter/addRule', { rule: ruleData });
    if ((response as any)?.dryRun) return { uuid: '(dry run: nothing created)', success: true };
    
    if (this.debugMode) {
      logger.debug('[FirewallRuleResource] addRule response:', response);
    }
    
    if (response.uuid) {
      // Store in cache immediately
      const createdRule: FirewallRule = {
        uuid: response.uuid,
        ...ruleData
      };
      this.rulesCache.set(response.uuid, createdRule);
      
      // Apply changes and save configuration to persist
      await this.applyChanges();
      
      // Force a refresh of the rules to ensure consistency
      // This helps ensure the rule is properly loaded in OPNsense's internal state
      try {
        const refreshedRules = await this.getAllRules();
        if (this.debugMode) {
          logger.debug(`[FirewallRuleResource] After refresh, total rules: ${refreshedRules.length}`);
          const foundInList = refreshedRules.some(r => r.uuid === response.uuid);
          logger.debug(`[FirewallRuleResource] New rule ${response.uuid} found in list: ${foundInList}`);
        }
      } catch (refreshError) {
        logger.warn('Could not refresh rules after creation:', refreshError);
      }
      
      // Verify the rule was created successfully
      // A failed read-back must not turn a created rule into a failed create.
      const verifyRule = await this.get(response.uuid).catch(() => null);
      if (verifyRule) {
        // Update cache with verified rule
        this.rulesCache.set(response.uuid, verifyRule);
        logger.info(`Rule ${response.uuid} created and verified successfully`);
        
        // Double-check it appears in the list
        const allRules = await this.list().catch(() => null);
        const inList = allRules === null || allRules.some(r => r.uuid === response.uuid);
        
        if (!inList) {
          logger.warn(`Rule ${response.uuid} exists individually but not in list!`);
          logger.warn('This may indicate a persistence issue. Attempting additional apply...');
          
          // Try additional apply methods
          await this.forceApply();
        }
      } else {
        logger.warn(`Rule ${response.uuid} was created but could not be verified immediately`);
      }
      
      return { uuid: response.uuid, success: true };
    }

    throw new Error('Failed to create firewall rule: No UUID returned');
  }

  /**
   * Update a firewall rule
   */
  async update(uuid: string, updates: Partial<FirewallRule>): Promise<boolean> {
    requireUuid(uuid);
    const existing = await this.get(uuid);
    if (!existing) {
      throw new Error(`Firewall rule ${uuid} not found`);
    }

    // Send only the changed fields. setRule merges them into the stored
    // rule, so the rest is untouched. Re-posting the whole rule from getRule
    // breaks as OPNsense adds fields: since 26.x getRule returns `audit`,
    // which setRule rejects with HTTP 500 ("Unexpected error").
    const changes: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(await this.resolveNames(updates))) {
      if (k !== 'uuid' && v !== undefined) changes[k] = v;
    }
    if (!Object.keys(changes).length) return true;

    const res: any = await this.client.post(`/firewall/filter/setRule/${uuid}`, { rule: changes });
    if (res?.dryRun) return true;
    if (res?.result && res.result !== 'saved') {
      throw new Error(`OPNsense refused the rule change: ${JSON.stringify(res.validations ?? res)}`);
    }
    await this.applyChanges();
    return true;
  }

  /**
   * Where a stored rule is evaluated, or null when that cannot be read back
   * (or nothing was stored: a dry run).
   */
  async place(uuid: string): Promise<RulePlace | null> {
    if (this.client.isDryRun?.() || !UUID_RE.test(uuid)) return null;
    const rule: any = await this.get(uuid).catch(() => null);
    if (!rule?.prio_group) return null;
    return { tier: tierOf(rule.prio_group), sequence: String(rule.sequence ?? ''), interfaces: this.selectedKeys(rule.interface) };
  }

  /** The stored rules, with the priority group OPNsense gives them. */
  private async placedRules(): Promise<Array<PlacedRule & { description: string }>> {
    const stored = (await this.client.get('/firewall/filter/get'))?.filter?.rules?.rule ?? {};
    return Object.entries<any>(stored).map(([uuid, r]) => ({
      uuid, group: String(r.prio_group ?? ''), sequence: Number(r.sequence), description: String(r.description ?? ''),
    }));
  }

  /**
   * Put a rule right before another one in the same tier. `renumbered` counts
   * the other rules that got a new sequence to make room.
   */
  async move(uuid: string, before: string): Promise<{ sequence: number; moved: boolean; renumbered: number }> {
    requireUuid(uuid);
    requireUuid(before);
    if (uuid === before) throw new Error('uuid and before are the same rule');
    const rules = await this.placedRules();
    const [rule, target] = [uuid, before].map(id => {
      const found = rules.find(r => r.uuid === id);
      if (!found) throw new Error(`Firewall rule ${id} not found. Automatic rules and rules of the old rules page cannot be moved.`);
      return found;
    });
    if (rule.group !== target.group) {
      const [a, b] = [tierOf(rule.group), tierOf(target.group)];
      throw new Error(a === b
        ? 'These rules are on interface groups with a different order of their own, which decides before the sequence does. Nothing was changed.'
        : `The rule is in the ${a} tier and the other one in the ${b} tier. The tier decides before the sequence does, ` +
          'so a rule only moves within its tier; its interfaces decide which tier that is. Nothing was changed.');
    }

    const changes = planMove(rules, uuid, before);
    if (!changes.length) return { sequence: rule.sequence, moved: false, renumbered: 0 };
    // Checked before anything is saved, so a wrong plan never leaves a pending order behind (#225).
    if (!isRightBefore(withChanges(rules, changes), uuid, before)) {
      throw new Error('Could not work out sequence numbers that put the rule right before the other one. Nothing was changed. Check list_firewall_rule_order.');
    }
    const saved: typeof changes = [];
    for (const c of changes) {
      let res: any;
      try {
        res = await this.client.post(`/firewall/filter/setRule/${c.uuid}`, { rule: { sequence: String(c.sequence) } });
      } catch (error: any) {
        // A timeout or HTTP error halfway must not leave a pending order behind either.
        // The failed save may still have reached OPNsense (a timeout), so it is put back too.
        const undone = await this.restoreSequences(rules, [...saved, c], c.uuid);
        throw new Error(`Saving sequence ${c.sequence} for rule ${c.uuid} failed: ${error?.message ?? error}. The new order was not applied${undone}.`);
      }
      if (!isDryRunResponse(res) && res?.result !== 'saved') {
        const undone = await this.restoreSequences(rules, saved);
        throw new Error(`OPNsense refused sequence ${c.sequence} for rule ${c.uuid}: ${JSON.stringify(res?.validations ?? res)}. The new order was not applied${undone}.`);
      }
      saved.push(c);
    }
    const result = { sequence: changes[changes.length - 1].sequence, moved: true, renumbered: changes.length - 1 };
    if (this.client.isDryRun?.()) return result;
    if (!isRightBefore(await this.placedRules(), uuid, before)) {
      const undone = await this.restoreSequences(rules, saved);
      throw new Error(`The rule is not where it should be after saving; something else may have changed the rules. The new order was not applied${undone}. Check list_firewall_rule_order.`);
    }
    await this.applyChanges();
    return result;
  }

  /**
   * Put back the sequences saved so far, newest first, so that no pending order is left
   * for the next apply (#225). Returns a note for the error message.
   */
  private async restoreSequences(before: PlacedRule[], saved: Array<{ uuid: string }>, unsure?: string): Promise<string> {
    const failed: string[] = [];
    for (const c of [...saved].reverse()) {
      const old = before.find(r => r.uuid === c.uuid)!.sequence;
      const res: any = await this.client.post(`/firewall/filter/setRule/${c.uuid}`, { rule: { sequence: String(old) } }).catch(() => null);
      if (res?.result !== 'saved') failed.push(`${c.uuid} (was ${old}${c.uuid === unsure ? ', if the failed save reached OPNsense' : ''})`);
    }
    if (!saved.length) return '';
    return failed.length
      ? `, and these rules could not be given their old sequence back: ${failed.join(', ')}. Set them before the next apply`
      : ', and the old sequences were saved back';
  }

  /** Every stored rule as CSV, as OPNsense's own export writes it (26.1 and later). */
  async exportCsv(): Promise<string> {
    const csv: unknown = await this.client.get('/firewall/filter/download_rules');
    if (typeof csv !== 'string') throw new Error('OPNsense did not return a CSV file');
    return csv;
  }

  /**
   * Flatten a getRule response into the scalar form setRule expects.
   * Option objects are collapsed to a comma-joined list of their selected
   * keys; array fields (e.g. `categories`) are comma-joined; scalar fields
   * (including boolean "0"/"1" fields like `log`) are passed through
   * unchanged.
   *
   * Arrays matter here: getRule returns `categories` as an array (`[]`, or a
   * list of UUID strings), and setRule's PHP backend rejects a JSON array,
   * which surfaced to the caller as a bare MCP -32600. An empty array must
   * become an empty string, not "[]" or undefined.
   */
  static flattenRule(rule: Record<string, any>): Record<string, any> {
    const out: Record<string, any> = {};
    for (const [key, value] of Object.entries(rule)) {
      if (Array.isArray(value)) {
        out[key] = value.join(',');
      } else if (value && typeof value === 'object') {
        const selected = Object.entries(value)
          .filter(([, opt]) => opt && typeof opt === 'object' && (opt as any).selected == 1)
          .map(([optKey]) => optKey);
        out[key] = selected.join(',');
      } else {
        out[key] = value;
      }
    }
    return out;
  }

  /** A rule as get() returns it, reduced to the values that are set. */
  static selected(rule: Record<string, any>): Record<string, any> {
    return Object.fromEntries(Object.entries(FirewallRuleResource.flattenRule(rule)).filter(([, v]) => v !== '' && v !== null && v !== undefined));
  }

  /**
   * Delete a firewall rule
   */
  async delete(uuid: string): Promise<boolean> {
    requireUuid(uuid);
    const response = await this.client.post(`/firewall/filter/delRule/${uuid}`);
    if (isDryRunResponse(response)) return true;
    if (response.result === 'deleted') {
      await this.applyChanges();
      return true;
    }
    throw new Error(`Failed to delete rule ${uuid}`);
  }

  /**
   * Toggle rule enabled/disabled
   */
  async toggle(uuid: string): Promise<boolean> {
    const rule = await this.get(uuid);
    if (!rule) {
      throw new Error(`Firewall rule ${uuid} not found`);
    }

    const newState = rule.enabled === '1' ? '0' : '1';
    return this.update(uuid, { enabled: newState });
  }

  /**
   * Toggle rule logging on/off
   */
  async toggleLog(uuid: string): Promise<boolean> {
    const rule = await this.get(uuid);
    if (!rule) {
      throw new Error(`Firewall rule ${uuid} not found`);
    }

    const newState = rule.log === '1' ? '0' : '1';
    return this.update(uuid, { log: newState });
  }

  /**
   * Explicitly set rule logging on or off (idempotent)
   */
  async setLog(uuid: string, enabled: boolean): Promise<boolean> {
    return this.update(uuid, { log: enabled ? '1' : '0' });
  }

  /**
   * Apply firewall changes and save configuration
   */
  async applyChanges(): Promise<any> {
    // filter/apply reloads pf with the saved rules. On 24.1+ that is all that
    // is needed: there is no separate reconfigure, and the savepoint/rollback
    // actions some releases had are not part of a plain apply (26.7 dropped
    // them). The body must be '{}': an empty POST is rejected as invalid JSON.
    const response = await this.client.post('/firewall/filter/apply', {});
    if (this.debugMode) {
      logger.debug('[FirewallRuleResource] apply response:', response);
    }
    const status = typeof response?.status === 'string' ? response.status.trim().toLowerCase() : '';
    if (status && status !== 'ok' && !response?.dryRun) {
      throw new Error(`Applying firewall rules failed: ${JSON.stringify(response)}`);
    }
    return response;
  }


  /**
   * Force apply changes using multiple methods
   */
  async forceApply(): Promise<void> {
    // A rule missing from the list right after apply is almost always a
    // timing issue; apply once more after a short pause.
    await new Promise(resolve => setTimeout(resolve, 1000));
    await this.applyChanges();
  }

  /**
   * Validate firewall rule
   */
  validateRule(rule: FirewallRule): string[] {
    const errors: string[] = [];

    // Required fields
    if (!rule.action || !['pass', 'block', 'reject'].includes(rule.action)) {
      errors.push('Action must be pass, block, or reject');
    }

    // No interface is a floating rule on every interface: the tools ask for that explicitly.

    if (!rule.direction || !['in', 'out', 'any'].includes(rule.direction)) {
      errors.push('Direction must be in, out or any');
    }

    if (!rule.protocol) {
      errors.push('Protocol is required');
    }

    if (!rule.source_net) {
      errors.push('Source network is required');
    }

    if (!rule.destination_net) {
      errors.push('Destination network is required');
    }

    // Normalize protocol for validation (handle both cases and TCP/UDP)
    const normalizedProtocol = rule.protocol.toLowerCase();
    const isPortAllowedProtocol = ['tcp', 'udp', 'tcp/udp'].includes(normalizedProtocol);

    // Validate ports if specified
    if (rule.source_port && !isPortAllowedProtocol) {
      errors.push('Source port can only be specified for TCP, UDP, or TCP/UDP');
    }

    if (rule.destination_port && !isPortAllowedProtocol) {
      errors.push('Destination port can only be specified for TCP, UDP, or TCP/UDP');
    }

    return errors;
  }

  /**
   * Create a common firewall rule preset
   */
  createPreset(preset: string, params: any = {}): Partial<FirewallRule>[] {
    switch (preset) {
      case 'allow-web':
        // A rule takes one port, range or alias, so one rule each.
        return [['80', 'HTTP'], ['443', 'HTTPS']].map(([port, name]) => ({
          enabled: '1',
          action: 'pass',
          quick: '1',
          direction: 'in',
          ipprotocol: 'inet',
          protocol: 'tcp',
          source_net: params.source || 'any',
          destination_net: params.destination || 'any',
          destination_port: port,
          description: params.description ? `${params.description} (${name})` : `Allow ${name} traffic`
        }));

      case 'allow-ssh':
        return [{
          enabled: '1',
          action: 'pass',
          quick: '1',
          direction: 'in',
          ipprotocol: 'inet',
          protocol: 'tcp',
          source_net: params.source || 'any',
          destination_net: params.destination || 'any',
          destination_port: '22',
          description: params.description || 'Allow SSH access'
        }];

      case 'block-all':
        return [{
          enabled: '1',
          action: 'block',
          quick: '1',
          direction: 'in',
          ipprotocol: 'inet',
          protocol: 'any',
          source_net: 'any',
          destination_net: 'any',
          description: params.description || 'Block all traffic'
        }];

      default:
        throw new Error(`Unknown preset: ${preset}`);
    }
  }
}

export default FirewallRuleResource;
