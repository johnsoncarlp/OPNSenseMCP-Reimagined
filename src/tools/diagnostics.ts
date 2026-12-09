// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Status and diagnostics: gateway status, ping, traceroute, WireGuard status.
// Moved verbatim from src/index.ts (#29): definitions from ListTools, handlers
// from the CallTool switch, with `this` (the server) now `ctx`.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { statusHandler } from './shared.js';
import type { ToolEntry, ToolHandler } from './types.js';

// One handler for ping_host, traceroute_host (one switch case before).
const pingHostHandler: ToolHandler = async (ctx, args, name) => {
  await ctx.ensureInitialized();
  if (!args?.host) throw new McpError(ErrorCode.InvalidRequest, 'host parameter is required');
  try {
    const result = name === 'ping_host'
      ? await ctx.statusResource!.ping(args.host as string, {
          seconds: args.seconds as number | undefined,
          family: args.family as 'ip' | 'ip6' | undefined,
          sourceAddress: args.sourceAddress as string | undefined,
        })
      : await ctx.statusResource!.traceroute(args.host as string, {
          ipproto: args.ipproto as 'inet' | 'inet6' | undefined,
          protocol: args.protocol as 'udp' | 'icmp' | undefined,
          sourceAddress: args.sourceAddress as string | undefined,
        });
    return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
  } catch (error: any) {
    throw new McpError(ErrorCode.InternalError, `${name} failed: ${error.message}`);
  }
};

export const diagnosticsTools: ToolEntry[] = [
  {
    definition: {
      name: 'get_gateway_status',
      description: 'Status of every gateway as dpinger sees it: online/offline, packet loss, latency, monitor address',
      inputSchema: { type: 'object', properties: {} }
    },
    handler: statusHandler,
  },
  {
    definition: {
      name: 'ping_host',
      description: 'Ping a host from the firewall for a few seconds and return sent/received/loss and round-trip times. Changes nothing on the firewall.',
      inputSchema: {
        type: 'object',
        properties: {
          host: { type: 'string', description: 'Hostname or address' },
          seconds: { type: 'number', description: 'How long to ping, 1-30 (default 4, one packet per second)' },
          family: { type: 'string', enum: ['ip', 'ip6'], description: 'IPv4 (ip, default) or IPv6 (ip6)' },
          sourceAddress: { type: 'string', description: 'Send from this firewall address, e.g. an interface address to test from that VLAN' }
        },
        required: ['host']
      }
    },
    handler: pingHostHandler,
  },
  {
    definition: {
      name: 'traceroute_host',
      description: 'Traceroute from the firewall to a host. Changes nothing on the firewall; can take up to a minute.',
      inputSchema: {
        type: 'object',
        properties: {
          host: { type: 'string', description: 'Hostname or address' },
          ipproto: { type: 'string', enum: ['inet', 'inet6'], description: 'IPv4 (default) or IPv6' },
          protocol: { type: 'string', enum: ['icmp', 'udp'], description: 'Probe protocol (default icmp)' },
          sourceAddress: { type: 'string', description: 'Send from this firewall address' }
        },
        required: ['host']
      }
    },
    handler: pingHostHandler,
  },
  {
    definition: {
      name: 'get_wireguard_status',
      description: 'WireGuard instances, peers and live handshake status (private keys are never returned)',
      inputSchema: { type: 'object', properties: {} }
    },
    handler: statusHandler,
  },
];
