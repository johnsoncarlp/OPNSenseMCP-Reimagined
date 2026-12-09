// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Firewall aliases.
// Moved verbatim from src/index.ts (#29): definitions from ListTools, handlers
// from the CallTool switch, with `this` (the server) now `ctx`.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { resourceToolsHandler } from './shared.js';
import type { ToolEntry } from './types.js';

export const firewallAliasesTools: ToolEntry[] = [
  {
    definition: {
      name: 'list_firewall_aliases',
      description: 'List firewall aliases (name, type, entries, description, entries loaded in pf)',
      inputSchema: {
        type: 'object',
        properties: {
          search: { type: 'string', description: 'Filter by text in name, description or content' }
        }
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();
      const aliases = await ctx.firewallAliasResource!.list((args?.search as string) || '');
      return {
        content: [{
          type: 'text',
          text: JSON.stringify(aliases, null, 2)
        }]
      };
    },
  },
  {
    definition: {
      name: 'get_firewall_alias',
      description: 'Get one firewall alias by name or uuid',
      inputSchema: {
        type: 'object',
        properties: {
          alias: { type: 'string', description: 'Alias name or uuid' }
        },
        required: ['alias']
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();
      if (!args || !args.alias) {
        throw new McpError(ErrorCode.InvalidRequest, 'alias is required');
      }
      const alias = await ctx.firewallAliasResource!.get(args.alias as string);
      if (!alias) {
        throw new McpError(ErrorCode.InvalidRequest, `Alias ${args.alias} not found`);
      }
      return {
        content: [{
          type: 'text',
          text: JSON.stringify(alias, null, 2)
        }]
      };
    },
  },
  {
    definition: {
      name: 'create_firewall_alias',
      description: 'Create a firewall alias and apply it',
      inputSchema: {
        type: 'object',
        properties: {
          name: { type: 'string', description: 'Alias name (letters, digits, underscore)' },
          type: { type: 'string', description: 'host, network, port, url, urltable, geoip, networkgroup, mac, asn, dynipv6host, ...' },
          content: { type: 'array', items: { type: 'string' }, description: 'Entries: IPs, networks, ports, hostnames, URLs or other alias names, depending on type' },
          description: { type: 'string', description: 'Alias description' },
          enabled: { type: 'boolean', description: 'Enable alias', default: true }
        },
        required: ['name', 'type', 'content']
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();
      if (!args || !args.name || !args.type || !Array.isArray(args.content)) {
        throw new McpError(ErrorCode.InvalidRequest, 'name, type and content (array) are required');
      }
      try {
        const result = await ctx.firewallAliasResource!.create({
          name: args.name as string,
          type: args.type as string,
          content: args.content as string[],
          description: args.description as string | undefined,
          enabled: args.enabled as boolean | undefined
        });
        return {
          content: [{
            type: 'text',
            text: result.dryRun
              ? `DRY RUN: would have created alias ${args.name}; nothing was sent`
              : `Created and applied alias ${args.name} (uuid ${result.uuid})`
          }]
        };
      } catch (error: any) {
        throw new McpError(ErrorCode.InvalidRequest, error.message);
      }
    },
  },
  {
    definition: {
      name: 'update_firewall_alias',
      description: 'Change a firewall alias (entries, description, enabled) and apply it. Only the given fields are changed.',
      inputSchema: {
        type: 'object',
        properties: {
          alias: { type: 'string', description: 'Alias name or uuid' },
          content: { type: 'array', items: { type: 'string' }, description: 'Replace all entries with these' },
          addEntries: { type: 'array', items: { type: 'string' }, description: 'Entries to add (kept if already present)' },
          removeEntries: { type: 'array', items: { type: 'string' }, description: 'Entries to remove' },
          description: { type: 'string', description: 'New description' },
          enabled: { type: 'boolean', description: 'Enable/disable alias' }
        },
        required: ['alias']
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();
      if (!args || !args.alias) {
        throw new McpError(ErrorCode.InvalidRequest, 'alias is required');
      }
      try {
        const alias = await ctx.firewallAliasResource!.update(args.alias as string, {
          content: args.content as string[] | undefined,
          addEntries: args.addEntries as string[] | undefined,
          removeEntries: args.removeEntries as string[] | undefined,
          description: args.description as string | undefined,
          enabled: args.enabled as boolean | undefined
        });
        return {
          content: [{
            type: 'text',
            text: JSON.stringify(alias, null, 2)
          }]
        };
      } catch (error: any) {
        throw new McpError(ErrorCode.InvalidRequest, error.message);
      }
    },
  },
  {
    definition: {
      name: 'delete_firewall_alias',
      description: 'Delete a firewall alias and apply. OPNsense refuses if a rule or another alias still uses it.',
      inputSchema: {
        type: 'object',
        properties: {
          alias: { type: 'string', description: 'Alias name or uuid' }
        },
        required: ['alias']
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();
      if (!args || !args.alias) {
        throw new McpError(ErrorCode.InvalidRequest, 'alias is required');
      }
      try {
        const result = await ctx.firewallAliasResource!.delete(args.alias as string);
        return {
          content: [{
            type: 'text',
            text: result.dryRun
              ? `DRY RUN: would have deleted alias ${args.alias}; nothing was sent`
              : `Deleted alias ${args.alias} and applied`
          }]
        };
      } catch (error: any) {
        throw new McpError(ErrorCode.InvalidRequest, error.message);
      }
    },
  },
  {
    definition: {
      name: 'get_alias_contents',
      description: "What an alias holds in the firewall right now: host names resolved to addresses, MAC aliases to every address seen, URL tables to their entries",
      inputSchema: {
        "type": "object",
        "properties": {
          "alias": {
            "type": "string",
            "description": "Alias name"
          },
          "limit": {
            "type": "number",
            "description": "Most entries to return (default 500)"
          }
        },
        "required": [
          "alias"
        ]
      }
    },
    handler: resourceToolsHandler,
  },
  {
    definition: {
      name: 'find_aliases_for_ip',
      description: "Every alias (and interface network) that contains an address right now: which rules could match this host",
      inputSchema: {
        "type": "object",
        "properties": {
          "ip": {
            "type": "string",
            "description": "IP address"
          }
        },
        "required": [
          "ip"
        ]
      }
    },
    handler: resourceToolsHandler,
  },
];
