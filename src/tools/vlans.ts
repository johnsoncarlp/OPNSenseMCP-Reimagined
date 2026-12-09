// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: VLANs.
// Moved verbatim from src/index.ts (#29): definitions from ListTools, handlers
// from the CallTool switch, with `this` (the server) now `ctx`.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import type { ToolEntry } from './types.js';

export const vlansTools: ToolEntry[] = [
  {
    definition: {
      name: 'list_vlans',
      description: 'List all VLANs',
      inputSchema: {
        type: 'object',
        properties: {}
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();
      const vlans = await ctx.vlanResource!.list();
      return {
        content: [{
          type: 'text',
          text: JSON.stringify(vlans, null, 2)
        }]
      };
    },
  },
  {
    definition: {
      name: 'get_vlan',
      description: 'Get VLAN details',
      inputSchema: {
        type: 'object',
        properties: {
          tag: { type: 'string', description: 'VLAN tag number' }
        },
        required: ['tag']
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();
      if (!args || !args.tag) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'tag parameter is required'
        );
      }
      const vlan = await ctx.vlanResource!.findByTag(args.tag as string);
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
    definition: {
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
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      if (!args || !args.interface || !args.tag) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'interface and tag parameters are required'
        );
      }

      try {
        const result = await ctx.vlanResource!.create({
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
    definition: {
      name: 'delete_vlan',
      description: 'Delete a VLAN',
      inputSchema: {
        type: 'object',
        properties: {
          tag: { type: 'string', description: 'VLAN tag to delete' }
        },
        required: ['tag']
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      if (!args || !args.tag) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'tag parameter is required'
        );
      }

      try {
        await ctx.vlanResource!.deleteByTag(args.tag as string);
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
    definition: {
      name: 'update_vlan',
      description: 'Update VLAN description',
      inputSchema: {
        type: 'object',
        properties: {
          tag: { type: 'string', description: 'VLAN tag' },
          description: { type: 'string', description: 'New description' }
        },
        required: ['tag', 'description']
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      if (!args || !args.tag || !args.description) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'tag and description parameters are required'
        );
      }

      try {
        const vlan = await ctx.vlanResource!.findByTag(args.tag as string);
        if (!vlan || !vlan.uuid) {
          throw new Error(`VLAN ${args.tag} not found`);
        }

        await ctx.vlanResource!.update(vlan.uuid, {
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
];
