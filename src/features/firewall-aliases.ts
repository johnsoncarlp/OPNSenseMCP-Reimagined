// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Firewall aliases.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { FirewallAliasResource } from '../resources/firewall/alias.js';
import { defineFeature, required } from './define.js';

export default defineFeature({
  name: 'firewall-aliases',
  title: 'Firewall aliases',
  resources: ({ client }) => ({ aliases: new FirewallAliasResource(client) }),
  tools: [
    {
      name: 'list_firewall_aliases',
      description: 'List firewall aliases (name, type, entries, description, entries loaded in pf)',
      inputSchema: {
        type: 'object',
        properties: {
          search: { type: 'string', description: 'Filter by text in name, description or content' }
        }
      },
      writes: 'none',
      requires: { minVersion: '19.7' },
      handler: async ({ res, args }) => {
        const aliases = await res.aliases.list((args?.search as string) || '');
        return {
          content: [{
            type: 'text',
            text: JSON.stringify(aliases, null, 2)
          }]
        };
      },
    },
    {
      name: 'get_firewall_alias',
      description: 'Get one firewall alias by name or uuid',
      inputSchema: {
        type: 'object',
        properties: {
          alias: { type: 'string', description: 'Alias name or uuid' }
        },
        required: ['alias']
      },
      writes: 'none',
      requires: { minVersion: '19.7' },
      handler: async ({ res, args }) => {
        if (!args || !args.alias) {
          throw new McpError(ErrorCode.InvalidRequest, 'alias is required');
        }
        const alias = await res.aliases.get(args.alias as string);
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
      name: 'create_firewall_alias',
      description: 'Create a firewall alias and apply it. An external alias starts empty: fill it with alias_table_add.',
      inputSchema: {
        type: 'object',
        properties: {
          name: { type: 'string', description: 'Alias name (letters, digits, underscore)' },
          type: { type: 'string', description: 'host, network, port, url, urltable, geoip, networkgroup, mac, asn, dynipv6host, ...' },
          content: { type: 'array', items: { type: 'string' }, description: 'Entries: IPs, networks, ports, hostnames, URLs or other alias names, depending on type. Leave out for an external alias' },
          description: { type: 'string', description: 'Alias description' },
          enabled: { type: 'boolean', description: 'Enable alias', default: true }
        },
        required: ['name', 'type']
      },
      writes: 'firewall',
      requires: { minVersion: '19.7' },
      handler: async ({ res, args }) => {
        if (!args || !args.name || !args.type) {
          throw new McpError(ErrorCode.InvalidRequest, 'name and type are required');
        }
        try {
          const result = await res.aliases.create({
            name: args.name as string,
            type: args.type as string,
            content: (args.content as string[] | undefined) ?? [],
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
      },
      writes: 'firewall',
      requires: { minVersion: '19.7' },
      handler: async ({ res, args }) => {
        if (!args || !args.alias) {
          throw new McpError(ErrorCode.InvalidRequest, 'alias is required');
        }
        try {
          const alias = await res.aliases.update(args.alias as string, {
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
      name: 'delete_firewall_alias',
      description: 'Delete a firewall alias and apply. OPNsense refuses if a rule or another alias still uses it.',
      inputSchema: {
        type: 'object',
        properties: {
          alias: { type: 'string', description: 'Alias name or uuid' }
        },
        required: ['alias']
      },
      writes: 'firewall',
      requires: { minVersion: '19.7' },
      handler: async ({ res, args }) => {
        if (!args || !args.alias) {
          throw new McpError(ErrorCode.InvalidRequest, 'alias is required');
        }
        try {
          const result = await res.aliases.delete(args.alias as string);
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
      name: 'alias_table_add',
      description: 'Block or allow an address right now: add it to the live table of an external alias, which rules refer to. Not saved: it lasts until the alias is loaded again (reboot, filter reload or a change to the alias). Host and network aliases are refused; use update_firewall_alias for those.',
      inputSchema: {
        type: 'object',
        properties: {
          alias: { type: 'string', description: 'Name of an alias of type external' },
          address: { type: 'string', description: 'IPv4 or IPv6 address, or a network such as 192.0.2.0/24. Sent in the form pf lists it: lower case, IPv6 shortened, a network without host bits (192.0.2.5/24 becomes 192.0.2.0/24)' },
        },
        required: ['alias', 'address'],
      },
      writes: 'firewall',
      level: 'operate',
      requires: { minVersion: '19.7' },  // firewall/alias_util
      json: async ({ res, args }) => res.aliases.changeTable(required(args, 'alias'), 'add', required(args, 'address')),
    },
    {
      name: 'alias_table_remove',
      description: 'Take an address out of the live table of an external alias, for example to end a block made with alias_table_add. Not saved.',
      inputSchema: {
        type: 'object',
        properties: {
          alias: { type: 'string', description: 'Name of an alias of type external' },
          address: { type: 'string', description: 'IPv4 or IPv6 address, or a network such as 192.0.2.0/24. Sent in the form pf lists it: lower case, IPv6 shortened, a network without host bits (192.0.2.5/24 becomes 192.0.2.0/24)' },
        },
        required: ['alias', 'address'],
      },
      writes: 'firewall',
      level: 'operate',
      requires: { minVersion: '19.7' },  // firewall/alias_util
      json: async ({ res, args }) => res.aliases.changeTable(required(args, 'alias'), 'delete', required(args, 'address')),
    },
    {
      name: 'alias_table_flush',
      description: 'Empty the live table of an external alias: every address added with alias_table_add is gone. Not saved.',
      inputSchema: {
        type: 'object',
        properties: {
          alias: { type: 'string', description: 'Name of an alias of type external' },
        },
        required: ['alias'],
      },
      writes: 'firewall',
      level: 'operate',
      requires: { minVersion: '19.7' },  // firewall/alias_util
      json: async ({ res, args }) => res.aliases.changeTable(required(args, 'alias'), 'flush'),
    },
    {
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
      },
      writes: 'none',
      requires: { minVersion: '19.7' },
      json: async ({ res, args }) => res.aliases.liveContents(required(args, 'alias'), args.limit as number | undefined),
    },
    {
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
      },
      writes: 'none',
      requires: { minVersion: '19.7' },
      json: async ({ res, args }) => res.aliases.aliasesContaining(required(args, 'ip')),
    },
  ],
});
