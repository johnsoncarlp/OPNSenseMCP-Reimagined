// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Firewall log and states.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { FirewallLogResource } from '../resources/diagnostics/firewall-log.js';
import { StatusResource } from '../resources/diagnostics/status.js';
import { defineFeature } from './define.js';

export default defineFeature({
  name: 'firewall-log',
  title: 'Firewall log and states',
  resources: ({ client }) => ({
    log: new FirewallLogResource(client),
    status: new StatusResource(client),
  }),
  tools: [
    {
      name: 'get_firewall_log',
      description: 'Read the live firewall (filter) log, newest first, to see what was passed or blocked and by which rule. ' +
        'The log is a small ring buffer (often only minutes on a busy firewall). Filters are applied after reading `limit` lines.',
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'number', description: 'Log lines to scan, newest first (default 500, max 5000)' },
          action: { type: 'string', enum: ['pass', 'block', 'reject', 'rdr', 'nat', 'binat'], description: 'Only this action' },
          interface: { type: 'string', description: 'Interface device (vlan0.200) or description (IoT), case-insensitive' },
          host: { type: 'string', description: 'IP that is either source or destination' },
          src: { type: 'string', description: 'Exact source IP' },
          dst: { type: 'string', description: 'Exact destination IP' },
          port: { type: 'string', description: 'Source or destination port' },
          rule: { type: 'string', description: 'Substring of the matching rule description, e.g. "Default deny"' }
        }
      },
      writes: 'none',
      requires: { minVersion: '19.7' },
      handler: async ({ res, args }) => {
        const result = await res.log.getLog((args || {}) as any);
        return {
          content: [{
            type: 'text',
            text: JSON.stringify(result, null, 2)
          }]
        };
      },
    },
    {
      name: 'list_firewall_states',
      description: 'List live pf states (active connections) tracked by the firewall, optionally filtered by text or by the rule that created them',
      inputSchema: {
        type: 'object',
        properties: {
          search: { type: 'string', description: 'Free-text filter: address, port or protocol' },
          ruleId: { type: 'string', description: 'Only states created by this rule (its uuid)' },
          limit: { type: 'number', description: 'Max rows (default 100)' }
        }
      },
      writes: 'none',
      requires: { minVersion: '21.7' },
      handler: async ({ res, args }) => {
        const result = await res.log.queryStates((args || {}) as any);
        return {
          content: [{
            type: 'text',
            text: JSON.stringify(result, null, 2)
          }]
        };
      },
    },
    {
      name: 'clear_firewall_states',
      description: 'Drop existing firewall states (connections) matching an address/network or created by one rule, so they are re-evaluated against the current rules. Needs a filter or ruleId; never drops everything.',
      inputSchema: {
        type: 'object',
        properties: {
          filter: { type: 'string', description: 'Address or network whose states to drop' },
          ruleId: { type: 'string', description: 'pf rule id (as get_firewall_log reports it) whose states to drop' }
        }
      },
      writes: 'firewall',
      requires: { minVersion: '21.7' },
      handler: async ({ res, args, ctx }) => {
        try {
          const result = await res.status.killStates({
            filter: args?.filter as string | undefined,
            ruleId: args?.ruleId as string | undefined,
          });
          return { content: [{ type: 'text', text: result.dryRun
            ? ctx.writeDone('Dropped the matching firewall states')
            : `Dropped ${result.dropped ?? 'the matching'} firewall state(s).` }] };
        } catch (error: any) {
          throw new McpError(ErrorCode.InternalError, `clear_firewall_states failed: ${error.message}`);
        }
      },
    },
  ],
});
