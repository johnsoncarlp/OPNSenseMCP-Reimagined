// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson
// Copyright (c) 2026 Mathias Rangger

// Tools: DNS blocklist (Unbound), DNSBL subscriptions and allowlist, and the
// host overrides and query forwarding of Unbound.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { DnsBlocklistResource } from '../resources/services/dns/blocklist.js';
import { DnsblAllowlistResource } from '../resources/services/dns/dnsbl-allowlist.js';
import { DnsOverridesResource } from '../resources/services/dns/overrides.js';
import { DnsQueryResource, type DnsQuerySearch } from '../resources/services/dns/queries.js';
import { defineFeature, required } from './define.js';

export default defineFeature({
  name: 'dns',
  title: 'DNS (Unbound)',
  resources: ({ client }) => ({
    blocklist: new DnsBlocklistResource(client),
    allowlist: new DnsblAllowlistResource(client),
    queries: new DnsQueryResource(client),
    overrides: new DnsOverridesResource(client),
  }),
  tools: [
    {
      name: 'search_dns_queries',
      description: 'Queries Unbound answered, newest first: client, domain, passed or blocked, and by which list. The DNS side of "why doesn\'t this site load?". Needs Unbound DNS reporting to be on.',
      inputSchema: {
        type: 'object',
        properties: {
          search: { type: 'string', description: 'Text in any column: domain, client name, blocklist' },
          client: { type: 'string', description: 'Client address. Searches its own history; without it only the newest 1000 queries of all clients' },
          hours: { type: 'number', description: 'Only queries from the last hours. With client the default is 24; without it, the newest 1000 queries of any age' },
          action: { type: 'string', enum: ['Pass', 'Block', 'Drop'], description: 'Only queries with this outcome' },
          limit: { type: 'number', description: 'Queries to return (default 50, max 1000)' }
        }
      },
      writes: 'none',
      requires: { minVersion: '23.1' },
      json: ({ res, args }) => res.queries.search(args as DnsQuerySearch),
    },
    {
      name: 'test_dns_blocklist',
      description: 'Would Unbound block this domain, and because of which list or policy?',
      inputSchema: {
        type: 'object',
        properties: {
          domain: { type: 'string', description: 'Domain to test' },
          source: { type: 'string', description: 'Test as this client address, for policies that apply to some networks only' }
        },
        required: ['domain']
      },
      writes: 'none',
      requires: { minVersion: '25.7.8' },
      json: async ({ res, args }) => res.queries.testBlocklist(required(args, 'domain'), args.source as string | undefined),
    },
    {
      name: 'get_dns_stats',
      description: 'Unbound totals: queries, share blocked, busiest and most blocked domains. Needs Unbound DNS reporting to be on.',
      inputSchema: {
        type: 'object',
        properties: { top: { type: 'number', description: 'Domains per list (default 10, max 100)' } }
      },
      writes: 'none',
      requires: { minVersion: '23.1' },
      json: ({ res, args }) => res.queries.stats((args.top as number) || undefined),
    },
    {
      name: 'reverse_lookup',
      description: 'Names of IP addresses, as the firewall resolves them. null: no name.',
      inputSchema: {
        type: 'object',
        properties: { addresses: { type: 'array', items: { type: 'string' }, description: 'IP addresses' } },
        required: ['addresses']
      },
      writes: 'none',
      json: ({ res, args }) => res.queries.reverse(args.addresses as string[]),
    },
    {
      name: 'list_dns_host_overrides',
      description: 'Unbound host overrides: the names the firewall answers itself, with their record type (A, AAAA, MX), address or mail host, aliases, and whether each is enabled. Domains blocked with block_domain are listed here too.',
      inputSchema: {
        type: 'object',
        properties: { search: { type: 'string', description: 'Only overrides with this text in any column: host name, domain, address, description' } }
      },
      writes: 'none',
      requires: { minVersion: '25.1' },  // unbound/settings/searchHostOverride
      json: ({ res, args }) => res.overrides.listHostOverrides((args.search as string) || ''),
    },
    {
      name: 'list_dns_forwards',
      description: 'Unbound query forwarding: the DNS servers queries are sent to, for one domain or for all (empty domain), with port and whether each is enabled. DNS-over-TLS servers are not listed.',
      inputSchema: {
        type: 'object',
        properties: { search: { type: 'string', description: 'Only forwards with this text in any column: domain, server, description' } }
      },
      writes: 'none',
      requires: { minVersion: '25.1' },  // unbound/settings/searchForward: query forwarding; before 25.1 it lists DNS-over-TLS servers
      json: ({ res, args }) => res.overrides.listForwards((args.search as string) || ''),
    },
    {
      name: 'list_dnsbl_policies',
      description: "Unbound DNS blocklist policies with their allowlist, blocklist and source networks",
      inputSchema: {
        "type": "object",
        "properties": {}
      },
      writes: 'none',
      requires: { minVersion: '25.7.8' },
      json: ({ res }) => res.allowlist.listPolicies(),
    },
    {
      name: 'update_dnsbl_allowlist',
      description: "Add or remove allowlist entries on a DNS blocklist policy, then reload the blocklists (takes ~30 s). Domains cover the domain and its subdomains.",
      inputSchema: {
        "type": "object",
        "properties": {
          "policy": {
            "type": "string",
            "description": "Policy description or uuid (optional when there is only one)"
          },
          "addDomains": {
            "type": "array",
            "items": {
              "type": "string"
            },
            "description": "Domains to allow, e.g. example.com"
          },
          "removeDomains": {
            "type": "array",
            "items": {
              "type": "string"
            },
            "description": "Domains to stop allowing"
          },
          "addPatterns": {
            "type": "array",
            "items": {
              "type": "string"
            },
            "description": "Raw regular expressions to add"
          },
          "removePatterns": {
            "type": "array",
            "items": {
              "type": "string"
            },
            "description": "Raw regular expressions to remove"
          }
        }
      },
      writes: 'firewall',
      requires: { minVersion: '25.7.8' },
      json: ({ res, args }) => res.allowlist.update(args),
    },
    {
      name: 'list_dns_blocklist',
      description: 'List all DNS blocklist entries',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { minVersion: '21.7' },  // unbound/settings/get
      handler: async ({ res }) => {
        try {
          const blocklist = await res.blocklist.list();
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(blocklist, null, 2)
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to list DNS blocklist: ${error.message}`
          );
        }
      },
    },
    {
      name: 'block_domain',
      description: 'Add a domain to the DNS blocklist',
      inputSchema: {
        type: 'object',
        properties: {
          domain: { 
            type: 'string', 
            description: 'Domain to block, exactly this name: example.com does not include www.example.com' 
          },
          description: {
            type: 'string',
            description: 'Optional description for the block'
          }
        },
        required: ['domain']
      },
      writes: 'firewall',
      requires: { minVersion: '22.1.5' },  // unbound/settings/*HostOverride
      handler: async ({ res, args }) => {
        if (!args || !args.domain) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'domain parameter is required'
          );
        }

        try {
          const result = await res.blocklist.blockDomain(
            args.domain as string,
            args.description as string
          );

          return {
            content: [{
              type: 'text',
              text: `Successfully blocked domain ${args.domain} with UUID: ${result.uuid}`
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
      name: 'unblock_domain',
      description: 'Remove a domain from the DNS blocklist',
      inputSchema: {
        type: 'object',
        properties: {
          domain: { 
            type: 'string', 
            description: 'Domain to unblock' 
          }
        },
        required: ['domain']
      },
      writes: 'firewall',
      requires: { minVersion: '22.1.5' },  // unbound/settings/*HostOverride
      handler: async ({ res, args }) => {
        if (!args || !args.domain) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'domain parameter is required'
          );
        }

        try {
          await res.blocklist.unblockDomain(args.domain as string);
          return {
            content: [{
              type: 'text',
              text: `Successfully unblocked domain ${args.domain}`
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
      name: 'block_multiple_domains',
      description: 'Block multiple domains at once',
      inputSchema: {
        type: 'object',
        properties: {
          domains: { 
            type: 'array',
            items: { type: 'string' },
            description: 'List of domains to block' 
          },
          description: {
            type: 'string',
            description: 'Optional description for the blocks'
          }
        },
        required: ['domains']
      },
      writes: 'firewall',
      requires: { minVersion: '22.1.5' },  // unbound/settings/*HostOverride
      handler: async ({ res, args }) => {
        if (!args || !args.domains || !Array.isArray(args.domains)) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'domains array parameter is required'
          );
        }

        try {
          const result = await res.blocklist.blockMultipleDomains(
            args.domains as string[],
            args.description as string
          );

          return {
            content: [{
              type: 'text',
              text: `Blocked ${result.blocked.length} domains successfully.\n` +
                    (result.failed.length > 0 ? `Failed to block: ${result.failed.join(', ')}` : '')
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
      name: 'apply_blocklist_category',
      description: 'Apply a predefined category of domain blocks',
      inputSchema: {
        type: 'object',
        properties: {
          category: { 
            type: 'string',
            enum: ['adult', 'malware', 'ads', 'social'],
            description: 'Category of domains to block' 
          }
        },
        required: ['category']
      },
      writes: 'firewall',
      requires: { minVersion: '22.1.5' },  // unbound/settings/*HostOverride
      handler: async ({ res, args }) => {
        if (!args || !args.category) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'category parameter is required'
          );
        }

        try {
          const result = await res.blocklist.applyBlocklistCategory(
            args.category as 'adult' | 'malware' | 'ads' | 'social'
          );

          return {
            content: [{
              type: 'text',
              text: `Applied ${args.category} blocklist category.\n` +
                    `Blocked ${result.blocked.length} domains successfully.\n` +
                    (result.failed.length > 0 ? `Failed to block: ${result.failed.join(', ')}` : '')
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
      name: 'search_dns_blocklist',
      description: 'Search DNS blocklist entries',
      inputSchema: {
        type: 'object',
        properties: {
          pattern: { 
            type: 'string', 
            description: 'Pattern to search for in domains or descriptions' 
          }
        },
        required: ['pattern']
      },
      writes: 'none',
      requires: { minVersion: '21.7' },  // unbound/settings/get
      handler: async ({ res, args }) => {
        if (!args || !args.pattern) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'pattern parameter is required'
          );
        }

        try {
          const results = await res.blocklist.searchBlocklist(args.pattern as string);
          const totalResults = results.subscriptions.length + results.manualBlocks.length;

          if (totalResults === 0) {
            return {
              content: [{
                type: 'text',
                text: `No blocklist entries found matching pattern "${args.pattern}"`
              }]
            };
          }

          const lines: string[] = [];
          if (results.subscriptions.length > 0) {
            lines.push('DNSBL Subscriptions:');
            for (const sub of results.subscriptions) {
              lines.push(`• ${sub.selectedLists.join(', ')} ${sub.enabled ? '(enabled)' : '(disabled)'}` +
                (sub.description ? ` - ${sub.description}` : ''));
            }
          }
          if (results.manualBlocks.length > 0) {
            if (lines.length > 0) lines.push('');
            lines.push('Manual Blocks:');
            for (const entry of results.manualBlocks) {
              lines.push(`• ${entry.host} ${entry.enabled ? '(enabled)' : '(disabled)'}` +
                (entry.description ? ` - ${entry.description}` : ''));
            }
          }

          return {
            content: [{
              type: 'text',
              text: `Found ${totalResults} blocklist entries:\n\n${lines.join('\n')}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to search blocklist: ${error.message}`
          );
        }
      },
    },
    {
      name: 'toggle_blocklist_entry',
      description: 'Enable/disable a DNS blocklist entry',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { 
            type: 'string', 
            description: 'UUID of the blocklist entry' 
          }
        },
        required: ['uuid']
      },
      writes: 'firewall',
      level: 'operate',
      requires: { minVersion: '22.1.5' },  // unbound/settings/*HostOverride
      handler: async ({ res, args }) => {
        if (!args || !args.uuid) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'uuid parameter is required'
          );
        }

        try {
          await res.blocklist.toggleBlocklistEntry(args.uuid as string);
          return {
            content: [{
              type: 'text',
              text: `Successfully toggled blocklist entry ${args.uuid}`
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
      name: 'list_available_dnsbl',
      description: 'List all available DNSBL subscription lists (e.g. OISD, Hagezi, Abuse.ch)',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { minVersion: '21.7' },  // unbound/settings/get
      handler: async ({ res }) => {
        try {
          const available = await res.blocklist.getAvailableDnsblLists();
          const lines = Object.entries(available)
            .map(([key, name]) => `  ${key}: ${name}`);
          return {
            content: [{
              type: 'text',
              text: `Available DNSBL lists (${lines.length}):\n\n${lines.join('\n')}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to list available DNSBL lists: ${error.message}`
          );
        }
      },
    },
    {
      name: 'add_dnsbl_subscription',
      description: 'Add a DNSBL subscription list (e.g. OISD, Hagezi, Abuse.ch ThreatFox)',
      inputSchema: {
        type: 'object',
        properties: {
          list_key: {
            type: 'string',
            description: 'The list key to add (e.g. "atf", "oisd1", "hgz003"). Use list_available_dnsbl to see valid keys.'
          },
          target_uuid: {
            type: 'string',
            description: 'Optional UUID of existing DNSBL entry to add the list to. If omitted, creates a new entry.'
          },
          description: {
            type: 'string',
            description: 'Description of a new entry (default: the name of the list)'
          }
        },
        required: ['list_key']
      },
      writes: 'firewall',
      requires: { minVersion: '25.7.8' },  // unbound/settings/{add,set,del,get}Dnsbl
      handler: async ({ res, args }) => {
        if (!args?.list_key) {
          throw new McpError(ErrorCode.InvalidRequest, 'list_key parameter is required');
        }

        try {
          const result = await res.blocklist.addDnsblSubscription(
            args.list_key as string,
            args.target_uuid as string | undefined,
            args.description as string | undefined
          );
          return {
            content: [{
              type: 'text',
              text: `Added DNSBL subscription to entry ${result.uuid}.\nActive lists: ${result.selectedLists.join(', ')}`
            }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
    },
    {
      name: 'remove_dnsbl_subscription',
      description: 'Remove a DNSBL subscription list. Deletes the entry if no lists remain.',
      inputSchema: {
        type: 'object',
        properties: {
          list_key: {
            type: 'string',
            description: 'The list key to remove (e.g. "atf", "oisd1")'
          },
          target_uuid: {
            type: 'string',
            description: 'UUID of the DNSBL entry to remove the list from'
          }
        },
        required: ['list_key', 'target_uuid']
      },
      writes: 'firewall',
      requires: { minVersion: '25.7.8' },  // unbound/settings/{add,set,del,get}Dnsbl
      handler: async ({ res, args }) => {
        if (!args?.list_key || !args?.target_uuid) {
          throw new McpError(ErrorCode.InvalidRequest, 'list_key and target_uuid parameters are required');
        }

        try {
          const result = await res.blocklist.removeDnsblSubscription(
            args.list_key as string,
            args.target_uuid as string
          );
          if (result.deleted) {
            return {
              content: [{
                type: 'text',
                text: `Removed last list from entry — DNSBL entry deleted.`
              }]
            };
          }
          return {
            content: [{
              type: 'text',
              text: `Removed list from entry. Remaining: ${result.remainingLists.join(', ')}`
            }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
    },
    {
      name: 'update_dnsbl_subscription',
      description: 'Update a DNSBL subscription entry (change lists, enable/disable, update description)',
      inputSchema: {
        type: 'object',
        properties: {
          target_uuid: {
            type: 'string',
            description: 'UUID of the DNSBL entry to update'
          },
          list_keys: {
            type: 'array',
            items: { type: 'string' },
            description: 'Replace all selected lists with these keys'
          },
          enabled: {
            type: 'boolean',
            description: 'Enable or disable the DNSBL entry'
          },
          description: {
            type: 'string',
            description: 'Update the description'
          }
        },
        required: ['target_uuid']
      },
      writes: 'firewall',
      requires: { minVersion: '25.7.8' },  // unbound/settings/{add,set,del,get}Dnsbl
      handler: async ({ res, args }) => {
        if (!args?.target_uuid) {
          throw new McpError(ErrorCode.InvalidRequest, 'target_uuid parameter is required');
        }

        try {
          const result = await res.blocklist.updateDnsblSubscription(
            args.target_uuid as string,
            {
              listKeys: args.list_keys as string[] | undefined,
              enabled: args.enabled as boolean | undefined,
              description: args.description as string | undefined,
            }
          );
          return {
            content: [{
              type: 'text',
              text: `Updated DNSBL entry ${result.uuid}.\nActive lists: ${result.selectedLists.join(', ')}`
            }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
    },
  ],
  mcpResources: [
    {
      uri: 'opnsense://dns/blocklist',
      name: 'DNS Blocklist',
      description: 'DNS blocklist entries',
      read: ({ res }) => res.blocklist.list(),
    },
  ],
});
