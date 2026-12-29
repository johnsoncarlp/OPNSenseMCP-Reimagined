// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Firewall log and states.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { FirewallLogResource, STATE_COUNT_KEYS, type FirewallStatesQuery } from '../resources/diagnostics/firewall-log.js';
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
          interface: { type: 'string', description: 'Interface: identifier (opt3), description (IoT) or device (vlan0.200)' },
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
      description: 'List live pf states (active connections), one line each, or count them with count_by. src, dst, host and port match exactly; search is free text.',
      inputSchema: {
        type: 'object',
        properties: {
          host: { type: 'string', description: 'Address or CIDR on either side' },
          src: { type: 'string', description: 'Source address or CIDR' },
          dst: { type: 'string', description: 'Destination address or CIDR' },
          port: { type: 'number', description: 'Source or destination port' },
          proto: { type: 'string', description: 'Protocol: tcp, udp, icmp, ...' },
          direction: { type: 'string', enum: ['in', 'out'], description: 'Direction, as the firewall sees it' },
          search: { type: 'string', description: 'Free text in any column, also the NAT address and rule' },
          ruleId: { type: 'string', description: 'Only states created by this rule (its uuid)' },
          count_by: { type: 'string', enum: [...STATE_COUNT_KEYS], description: 'Return only the number of states per value, e.g. route_to for the load per gateway' },
          limit: { type: 'number', description: 'States, or count_by values, to return (default 50, max 1000)' },
          verbose: { type: 'boolean', description: "OPNsense's full rows instead of one line per state (long)" }
        }
      },
      writes: 'none',
      requires: { minVersion: '21.7' },
      json: async ({ res, args }) => {
        const { count_by: countBy, ...query } = args;
        return res.log.queryStates({ ...query, countBy: countBy || undefined } as FirewallStatesQuery);
      },
    },
    {
      name: 'clear_firewall_states',
      description: 'Drop existing firewall states (connections) matching an address/network or created by one rule, so they are re-evaluated against the current rules. Needs a filter or ruleId; never drops everything.',
      inputSchema: {
        type: 'object',
        properties: {
          filter: { type: 'string', description: 'Address or network (IPv4 or IPv6, CIDR) whose states to drop: as source or destination. One plain IPv4 address also matches the NAT address and the gateway of a state; write 192.0.2.1/32 to leave those out' },
          ruleId: { type: 'string', description: 'Rule uuid (ruleId in get_firewall_log) whose states to drop. With filter: only states that match both' }
        }
      },
      writes: 'firewall',
      level: 'operate',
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
