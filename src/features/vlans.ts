// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: VLANs.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { VlanResource } from '../resources/vlan.js';
import { defineFeature } from './define.js';

export default defineFeature({
  name: 'vlans',
  title: 'VLANs',
  resources: ({ client }) => ({ vlans: new VlanResource(client) }),
  tools: [
    {
      name: 'list_vlans',
      description: 'List all VLANs',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { minVersion: '22.1.4' },  // interfaces/vlan_settings
      handler: async ({ res }) => {
        const vlans = await res.vlans.list();
        return {
          content: [{
            type: 'text',
            text: JSON.stringify(vlans, null, 2)
          }]
        };
      },
    },
    {
      name: 'get_vlan',
      description: 'Get VLAN details',
      inputSchema: {
        type: 'object',
        properties: {
          tag: { type: 'string', description: 'VLAN tag number' },
          interface: { type: 'string', description: 'Parent interface (e.g., igc3). Needed when several have this tag' }
        },
        required: ['tag']
      },
      writes: 'none',
      requires: { minVersion: '22.1.4' },  // interfaces/vlan_settings
      handler: async ({ res, args }) => {
        if (!args || !args.tag) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'tag parameter is required'
          );
        }
        const vlan = await res.vlans.findByTag(args.tag as string, args.interface as string | undefined);
        if (!vlan) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            `VLAN ${args.tag} not found`
          );
        }
        return {
          content: [{
            type: 'text',
            text: JSON.stringify(vlan, null, 2)
          }]
        };
      },
    },
    {
      name: 'create_vlan',
      description: 'Create a new VLAN',
      inputSchema: {
        type: 'object',
        properties: {
          interface: { type: 'string', description: 'Physical interface (e.g., igc3)' },
          tag: { type: 'string', description: 'VLAN tag (1-4094)' },
          description: { type: 'string', description: 'VLAN description' },
          pcp: { type: 'string', description: 'Priority Code Point (0-7)', default: '0' }
        },
        required: ['interface', 'tag']
      },
      writes: 'firewall',
      requires: { minVersion: '22.1.4' },  // interfaces/vlan_settings
      handler: async ({ res, args }) => {
        if (!args || !args.interface || !args.tag) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'interface and tag parameters are required'
          );
        }

        try {
          const result = await res.vlans.create({
            if: args.interface as string,
            tag: args.tag as string,
            descr: args.description as string || '',
            pcp: args.pcp as string || '0'
          });

          return {
            content: [{
              type: 'text',
              text: `Successfully created VLAN ${args.tag} with UUID: ${result.uuid}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
    {
      name: 'delete_vlan',
      description: 'Delete a VLAN',
      inputSchema: {
        type: 'object',
        properties: {
          tag: { type: 'string', description: 'VLAN tag to delete' },
          interface: { type: 'string', description: 'Parent interface (e.g., igc3). Needed when several have this tag' }
        },
        required: ['tag']
      },
      writes: 'firewall',
      requires: { minVersion: '22.1.4' },  // interfaces/vlan_settings
      handler: async ({ res, args }) => {
        if (!args || !args.tag) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'tag parameter is required'
          );
        }

        try {
          await res.vlans.deleteByTag(args.tag as string, args.interface as string | undefined);
          return {
            content: [{
              type: 'text',
              text: `Successfully deleted VLAN ${args.tag}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
    {
      name: 'update_vlan',
      description: 'Update VLAN description',
      inputSchema: {
        type: 'object',
        properties: {
          tag: { type: 'string', description: 'VLAN tag' },
          description: { type: 'string', description: 'New description' },
          interface: { type: 'string', description: 'Parent interface (e.g., igc3). Needed when several have this tag' }
        },
        required: ['tag', 'description']
      },
      writes: 'firewall',
      requires: { minVersion: '22.1.4' },  // interfaces/vlan_settings
      handler: async ({ res, args }) => {
        if (!args || !args.tag || !args.description) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'tag and description parameters are required'
          );
        }

        try {
          const vlan = await res.vlans.findByTag(args.tag as string, args.interface as string | undefined);
          if (!vlan || !vlan.uuid) {
            throw new Error(`VLAN ${args.tag} not found`);
          }

          await res.vlans.update(vlan.uuid, {
            descr: args.description as string
          });

          return {
            content: [{
              type: 'text',
              text: `Successfully updated VLAN ${args.tag}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
  ],
  mcpResources: [
    {
      uri: 'opnsense://vlans',
      name: 'VLANs',
      description: 'List of all configured VLANs',
      read: ({ res }) => res.vlans.list(),
    },
  ],
});
