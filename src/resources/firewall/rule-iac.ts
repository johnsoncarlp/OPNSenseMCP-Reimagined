// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

/**
 * Firewall Rule IaC Resource
 * Declarative firewall rule management for Infrastructure as Code
 */

import { z } from 'zod';
import { IaCResource } from '../base.js';
import { resourceRegistry } from '../registry.js';
import { choose } from './rule.js';
import { mapProtocol } from '../../utils/interface-mapper.js';

// Firewall rule properties schema
export const FirewallRulePropertiesSchema = z.object({
  enabled: z.boolean().default(true).describe('Enable/disable rule'),
  action: z.enum(['pass', 'block', 'reject']).describe('Rule action'),
  interface: z.string().describe('Interface name'),
  direction: z.enum(['in', 'out']).describe('Traffic direction'),
  ipprotocol: z.enum(['inet', 'inet6', 'inet46']).default('inet').describe('IP protocol version'),
  protocol: z.string().default('any').describe('Protocol (any, tcp, udp, icmp, etc.)'),
  source: z.string().default('any').describe('Source address/network or alias'),
  sourcePort: z.string().optional().describe('Source port or port range'),
  destination: z.string().default('any').describe('Destination address/network or alias'),
  destinationPort: z.string().optional().describe('Destination port or port range'),
  gateway: z.string().optional().describe('Optional gateway for policy routing'),
  log: z.boolean().default(false).describe('Log packets matching this rule'),
  description: z.string().optional().describe('Rule description'),
  category: z.string().optional().describe('Categories of the rule: names or UUIDs, comma-separated. Left out: an update keeps the categories the rule has; empty: none'),
  quick: z.boolean().default(true).describe('Stop processing after match'),
  sequence: z.coerce.number().int().optional().describe('Rule order/priority')
  // A misspelled property would be dropped, and the rule deployed wider than meant.
}).strict();

export type FirewallRuleProperties = z.infer<typeof FirewallRulePropertiesSchema>;

export class FirewallRuleResource extends IaCResource {
  readonly type = 'opnsense:firewall:rule';
  readonly schema = FirewallRulePropertiesSchema;

  constructor(id: string, name: string, properties: FirewallRuleProperties) {
    super(id, name, properties);
  }

  /**
   * Convert to OPNSense API payload
   */
  toAPIPayload(): any {
    const props = this._properties as FirewallRuleProperties;
    return {
      rule: {
        enabled: props.enabled ? '1' : '0',
        action: props.action,
        interface: props.interface,
        direction: props.direction,
        ipprotocol: props.ipprotocol,
        protocol: mapProtocol(props.protocol),
        source_net: props.source,
        source_port: props.sourcePort || '',
        destination_net: props.destination,
        destination_port: props.destinationPort || '',
        gateway: props.gateway || '',
        log: props.log ? '1' : '0',
        description: props.description || '',
        // OPNsense has no `category`: `categories` holds UUIDs, which resolvedPayload looks up (#224).
        ...(props.category !== undefined ? { categories: props.category } : {}),
        quick: props.quick ? '1' : '0',
        // Required by OPNsense, with its own default when left out.
        ...(props.sequence !== undefined ? { sequence: String(props.sequence) } : {})
      }
    };
  }

  /** Category names turned into the UUIDs OPNsense stores; an unknown name is refused (#224). */
  async resolvedPayload(client: { get(path: string): Promise<any> }): Promise<any> {
    const payload = this.toAPIPayload();
    const wanted = String(payload.rule.categories ?? '').split(',').map(s => s.trim()).filter(Boolean);
    if (!wanted.length) return payload;
    const form = (await client.get('/firewall/filter/getRule'))?.rule;
    // Without any category OPNsense returns an empty list here, not an object.
    const options = form?.categories && !Array.isArray(form.categories) ? form.categories : {};
    payload.rule.categories = [...new Set(wanted.map(n => choose('category', n, options)))].join(',');
    return payload;
  }

  /**
   * Update resource from API response
   */
  fromAPIResponse(response: any): void {
    if (response.rule || response) {
      const rule = response.rule || response;
      this._properties = {
        enabled: rule.enabled === '1',
        action: rule.action,
        interface: rule.interface,
        direction: rule.direction,
        ipprotocol: rule.ipprotocol || 'inet',
        protocol: rule.protocol || 'any',
        source: rule.source_net || 'any',
        sourcePort: rule.source_port || undefined,
        destination: rule.destination_net || 'any',
        destinationPort: rule.destination_port || undefined,
        gateway: rule.gateway || undefined,
        log: rule.log === '1',
        description: rule.description || undefined,
        // getRule gives `categories` as options keyed by UUID; keep the selected ones.
        category: rule.categories && typeof rule.categories === 'object' && !Array.isArray(rule.categories)
          ? Object.keys(rule.categories).filter(k => Number(rule.categories[k]?.selected) === 1).join(',') || undefined
          : (Array.isArray(rule.categories) ? rule.categories.join(',') : rule.categories) || undefined,
        quick: rule.quick !== '0',
        sequence: rule.sequence ? parseInt(rule.sequence) : undefined
      };
      
      // Set outputs
      this._outputs = {
        uuid: rule.uuid,
        sequence: rule.sequence,
        enabled: rule.enabled === '1'
      };
    }
  }

  /**
   * Get required permissions for this resource
   */
  getRequiredPermissions(): string[] {
    return [
      'firewall:filter:rule:read',
      'firewall:filter:rule:write',
      'firewall:filter:apply'
    ];
  }
}

// Register the firewall rule resource type
resourceRegistry.register({
  type: 'opnsense:firewall:rule',
  category: 'firewall',
  description: 'Firewall filter rule configuration',
  schema: FirewallRulePropertiesSchema,
  factory: (id, name, properties) => new FirewallRuleResource(id, name, properties as FirewallRuleProperties),
  examples: [
    {
      name: 'Allow SSH',
      description: 'Allow SSH access to the firewall',
      properties: {
        enabled: true,
        action: 'pass',
        interface: 'wan',
        direction: 'in',
        protocol: 'tcp',
        source: 'any',
        destination: 'any',
        destinationPort: '22',
        description: 'Allow SSH access'
      }
    },
    {
      name: 'Block All',
      description: 'Block all incoming traffic on WAN',
      properties: {
        enabled: true,
        action: 'block',
        interface: 'wan',
        direction: 'in',
        protocol: 'any',
        source: 'any',
        destination: 'any',
        description: 'Block all incoming traffic'
      }
    }
  ]
});