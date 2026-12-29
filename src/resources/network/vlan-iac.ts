// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

/**
 * VLAN Resource - IaC Implementation
 * Manages OPNSense VLAN configurations
 */

import { z } from 'zod';
import { IaCResource } from '../base.js';
import { resourceRegistry } from '../registry.js';

// VLAN properties schema
export const VlanPropertiesSchema = z.object({
  interface: z.string().describe('Physical interface (e.g., igc0, igc1)'),
  tag: z.coerce.number().int().min(1).max(4094).describe('VLAN tag (1-4094)'),
  description: z.string().optional().describe('VLAN description'),
  pcp: z.coerce.number().int().min(0).max(7).optional().default(0).describe('Priority Code Point (0-7)'),
  // OPNsense cannot disable a VLAN: accepting `false` created a live one (#260).
  enabled: z.boolean().optional().default(true).refine(v => v, 'OPNsense cannot disable a VLAN; leave it out of the deployment instead')
    .describe('Always true: OPNsense cannot disable a VLAN')
}).strict();

export type VlanProperties = z.infer<typeof VlanPropertiesSchema>;

export class VlanResource extends IaCResource {
  readonly type = 'opnsense:network:vlan';
  readonly schema = VlanPropertiesSchema;

  constructor(id: string, name: string, properties: VlanProperties) {
    super(id, name, properties);
  }

  /**
   * Convert to OPNSense API payload
   */
  toAPIPayload(): any {
    const props = this._properties as VlanProperties;
    return {
      vlan: {
        if: props.interface,
        tag: props.tag.toString(),
        descr: props.description || '',
        pcp: props.pcp?.toString() || '0'
      }
    };
  }

  /**
   * Update resource from API response
   */
  fromAPIResponse(response: any): void {
    if (response.vlan) {
      this._properties = {
        interface: response.vlan.if,
        tag: parseInt(response.vlan.tag),
        description: response.vlan.descr || undefined,
        pcp: response.vlan.pcp ? parseInt(response.vlan.pcp) : 0,
        enabled: true
      };
      
      // Set outputs
      this._outputs = {
        device: response.vlan.vlanif || `${response.vlan.if}_vlan${response.vlan.tag}`,
        interface: response.vlan.if,
        tag: parseInt(response.vlan.tag)
      };
    }
  }

  /**
   * Get required permissions for this resource
   */
  getRequiredPermissions(): string[] {
    return ['interfaces:vlan:edit'];
  }
}

// Register the VLAN resource type
resourceRegistry.register({
  type: 'opnsense:network:vlan',
  category: 'network',
  description: 'Virtual LAN (VLAN) interface configuration',
  schema: VlanPropertiesSchema,
  factory: (id, name, properties) => new VlanResource(id, name, properties as VlanProperties),
  examples: [
    {
      name: 'Guest Network VLAN',
      description: 'Create a VLAN for guest network isolation',
      properties: {
        interface: 'igc1',
        tag: 100,
        description: 'Guest Network VLAN'
      }
    },
    {
      name: 'IoT VLAN',
      description: 'Create a VLAN for IoT devices',
      properties: {
        interface: 'igc1',
        tag: 200,
        description: 'IoT Devices VLAN',
        pcp: 1
      }
    }
  ]
});
