// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: NAT: outbound, one-to-one, NPT and port forwards.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { flag } from '../utils/flag.js';
import { NATResource } from '../resources/firewall/nat.js';
import { defineFeature } from './define.js';

export default defineFeature({
  name: 'nat',
  title: 'NAT',
  resources: ({ client, ssh }) => ({ nat: new NATResource(client, ssh) }),
  tools: [
    {
      name: 'nat_list_outbound',
      description: 'List outbound (source) NAT rules, including the ones OPNsense generates automatically (automatic: true). Before 26.1 this also lists the rules from Firewall > NAT > Outbound (legacy: true, uuid "#<n>"), read from the config backup API. From 26.1.11, in automatic or disabled mode, manual rules are not in effect and the NAT API hides them; they are listed from the config backup API with inactive: true.',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { configReadBefore: '26.1' },
      handler: async ({ res }) => {
        try {
          const { rules, note } = await res.nat.listOutbound();
          return {
            content: [
              { type: 'text', text: JSON.stringify(rules, null, 2) },
              ...(note ? [{ type: 'text' as const, text: `Note: ${note}` }] : []),
            ]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to list outbound NAT rules: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_list_one_to_one',
      description: 'List 1:1 NAT rules (OPNsense API)',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { minVersion: '24.1.9' },  // firewall/one_to_one and firewall/npt: API-only listings
      json: ({ res }) => res.nat.listOneToOneRules(),
    },
    {
      name: 'nat_list_npt',
      description: 'List IPv6 network prefix translation (NPTv6) rules (OPNsense API)',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { minVersion: '24.1' },  // firewall/one_to_one and firewall/npt: API-only listings
      json: ({ res }) => res.nat.listNPTRules(),
    },
    {
      name: 'nat_list_port_forwards',
      description: 'List all port forward rules. API from OPNsense 26.1; before that read from the config backup API (legacy: true, uuid "#<n>").',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { configReadBefore: '26.1' },
      handler: async ({ res }) => {
        try {
          const rules = await res.nat.listPortForwards();
          return {
            content: [{
              type: 'text',
              text: JSON.stringify(rules, null, 2)
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to list port forward rules: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_get_mode',
      description: 'Get current outbound NAT mode (automatic, hybrid, manual, disabled). API from 26.1.11, config backup API before.',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { configReadBefore: '26.1.11' },
      handler: async ({ res }) => {
        try {
          const mode = await res.nat.getOutboundMode();
          return {
            content: [{
              type: 'text',
              text: `Current NAT mode: ${mode}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to get NAT mode: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_set_mode',
      description: 'Set outbound NAT mode (automatic, hybrid, manual, disabled). API from 26.1.11; SSH before.',
      inputSchema: {
        type: 'object',
        properties: {
          mode: {
            type: 'string',
            enum: ['automatic', 'hybrid', 'manual', 'advanced', 'disabled'],
            description: "NAT mode to set ('advanced' is OPNsense's name for manual)"
          }
        },
        required: ['mode']
      },
      writes: 'firewall',
      requires: { sshBefore: '26.1.11' },
      handler: async ({ res, args, ctx }) => {
        if (!args || !args.mode) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'mode parameter is required'
          );
        }

        try {
          const success = await res.nat.setOutboundMode(args.mode as any);
          return {
            content: [{
              type: 'text',
              text: success ? 
                ctx.writeDone(`NAT mode set to: ${args.mode}`) :
                `❌ Failed to set NAT mode to: ${args.mode}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to set NAT mode: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_create_outbound_rule',
      description: 'Create an outbound NAT rule',
      inputSchema: {
        type: 'object',
        properties: {
          interface: { type: 'string', description: 'Outbound interface (e.g., wan)' },
          source_net: { type: 'string', description: 'Source network (e.g., 192.168.1.0/24)' },
          destination_net: { type: 'string', description: 'Destination network (e.g., any)' },
          target: { type: 'string', description: 'NAT target IP or alias. Left out: the address of the interface. To not translate at all, use nonat' },
          nonat: { type: 'string', description: 'Set to "1" (or true) for no NAT (exception rule)' },
          description: { type: 'string', description: 'Rule description' },
          enabled: { type: 'string', description: '1 (or true) to enable, 0 (or false) to disable', default: '1' }
        },
        required: ['interface', 'source_net', 'destination_net']
      },
      writes: 'firewall',
      handler: async ({ res, args, ctx }) => {
        if (!args || !args.interface || !args.source_net || !args.destination_net) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'interface, source_net, and destination_net parameters are required'
          );
        }

        try {
          const result = await res.nat.createOutboundRule({
            interface: args.interface as string,
            source_net: args.source_net as string,
            destination_net: args.destination_net as string,
            target: args.target as string,
            nonat: flag(args.nonat, '0'),
            description: args.description as string,
            enabled: flag(args.enabled, '1')
          });

          return {
            content: [{
              type: 'text',
              text: ctx.writeDone(`Created outbound NAT rule with UUID: ${result.uuid}`)
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to create outbound NAT rule: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_delete_outbound_rule',
      description: 'Delete a manual outbound NAT rule by uuid, "#<n>" for a legacy rule (before 26.1, needs SSH), or its exact description if that is unique',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'NAT rule UUID (for API mode)' },
          description: { type: 'string', description: 'Exact rule description (used when no uuid is given)' }
        }
      },
      writes: 'firewall',
      requires: { partlySshBefore: '26.1' },
      handler: async ({ res, args, ctx }) => {
        if (!args || (!args.uuid && !args.description)) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'Either uuid (for API mode) or description (for SSH mode) parameter is required'
          );
        }

        try {
          const identifier = args.uuid || args.description;
          await res.nat.deleteOutboundRule(identifier as string);
          return {
            content: [{
              type: 'text',
              text: ctx.writeDone(`Deleted outbound NAT rule: ${identifier}`)
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to delete outbound NAT rule: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_create_port_forward',
      description: 'Create a port forward rule. Whether its traffic is let in differs by release, so give allow_traffic. API from OPNsense 26.1; before that over SSH, where a unique description is required.',
      inputSchema: {
        type: 'object',
        properties: {
          interface: { type: 'string', description: 'Inbound interface (e.g., wan)' },
          protocol: { type: 'string', enum: ['tcp', 'udp', 'tcp/udp'], description: 'Protocol' },
          destination_port: { type: 'string', description: 'External port, or range such as 8000-8010' },
          target: { type: 'string', description: 'Internal target IP' },
          local_port: { type: 'string', description: 'Internal port; for a range its first port (default: the same as outside)' },
          allow_traffic: { type: 'boolean', description: 'true: let the forwarded traffic in without a firewall rule. false: it stays blocked until a firewall rule allows it. Default: true up to OPNsense 25.7, false from 26.1' },
          description: { type: 'string', description: 'Rule description' },
          enabled: { type: 'string', description: '1 (or true) to enable, 0 (or false) to disable', default: '1' }
        },
        required: ['interface', 'protocol', 'destination_port', 'target']
      },
      writes: 'firewall',
      requires: { sshBefore: '26.1' },
      handler: async ({ res, args, ctx }) => {
        if (!args || !args.interface || !args.protocol || !args.destination_port || !args.target) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'interface, protocol, destination_port, and target parameters are required'
          );
        }

        try {
          const result = await res.nat.createPortForward({
            interface: args.interface as string,
            protocol: args.protocol as string,
            destination_port: args.destination_port as string,
            target: args.target as string,
            local_port: args.local_port as string | undefined,
            pass: args.allow_traffic as boolean | undefined,
            description: args.description as string,
            enabled: flag(args.enabled, '1')
          });

          return {
            content: [{
              type: 'text',
              text: ctx.writeDone(`Created port forward rule with UUID: ${result.uuid}`) + (result.pass
                ? '\nThe forwarded traffic is let in without a firewall rule (allow_traffic).'
                : '\nThe forwarded traffic is NOT let in by this rule (allow_traffic is false): it needs a firewall rule that passes it.')
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to create port forward: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_delete_port_forward',
      description: 'Delete a port forward rule. API from OPNsense 26.1; SSH before.',
      inputSchema: {
        type: 'object',
        properties: {
          uuid: { type: 'string', description: 'Port forward uuid, "#<n>" from nat_list_port_forwards before 26.1, or its exact unique description' }
        },
        required: ['uuid']
      },
      writes: 'firewall',
      requires: { sshBefore: '26.1' },
      handler: async ({ res, args, ctx }) => {
        if (!args || !args.uuid) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'uuid parameter is required'
          );
        }

        try {
          await res.nat.deletePortForward(args.uuid as string);
          return {
            content: [{
              type: 'text',
              text: ctx.writeDone(`Deleted port forward rule: ${args.uuid}`)
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to delete port forward: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_analyze_config',
      description: 'Analyze NAT configuration for issues',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { configReadBefore: '26.1.11' },
      handler: async ({ res }) => {
        try {
          const analysis = await res.nat.analyzeNATConfiguration();
          return {
            content: [{
              type: 'text',
              text: `NAT Configuration Analysis:
                
Mode: ${analysis.mode}

Rules:
- Outbound: ${analysis.rules.outbound}
- Port Forwards: ${analysis.rules.portForwards}
- One-to-One: ${analysis.rules.oneToOne}
- NPT (IPv6): ${analysis.rules.npt}

Issues:
${analysis.issues.length > 0 ? analysis.issues.map(i => `- ${i}`).join('\n') : '- No issues detected'}

Recommendations:
${analysis.recommendations.length > 0 ? analysis.recommendations.map(r => `- ${r}`).join('\n') : '- No recommendations'}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to analyze NAT configuration: ${error.message}`
          );
        }
      },
    },
    {
      name: 'nat_apply_changes',
      description: 'Apply NAT configuration changes',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'firewall',
      handler: async ({ res, ctx }) => {
        try {
          await res.nat.applyNATChanges();
          return {
            content: [{
              type: 'text',
              text: ctx.writeDone('NAT configuration changes applied')
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to apply NAT changes: ${error.message}`
          );
        }
      },
    },
  ],
});
