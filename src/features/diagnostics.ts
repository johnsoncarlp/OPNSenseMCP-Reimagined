// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Status and diagnostics: gateway status, ping, traceroute, WireGuard status.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { statusHandler } from './shared.js';
import { defineFeature, type FeatureTool } from './define.js';

// One handler for ping_host, traceroute_host (one switch case before).
const pingHostHandler: FeatureTool<unknown>['handler'] = async ({ ctx, args, name }) => {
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

export default defineFeature({
  name: 'diagnostics',
  title: 'Status and diagnostics',
  plugins: {
    // WireGuard moved from the os-wireguard plugin into core in 24.1.
    'os-wireguard': '/wireguard/general/get',
  },
  resources: () => ({}),
  tools: [
    {
      name: 'get_gateway_status',
      description: 'Status of every gateway as dpinger sees it: online/offline, packet loss, latency, monitor address',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { minVersion: '20.7.4' },
      handler: statusHandler,
    },
    {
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
      },
      writes: 'none',
      requires: { minVersion: '23.1.6' },
      handler: pingHostHandler,
    },
    {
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
      },
      writes: 'none',
      requires: { minVersion: '23.1.7' },
      handler: pingHostHandler,
    },
    {
      name: 'get_wireguard_status',
      description: 'WireGuard instances, peers and live handshake status (private keys are never returned)',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { minVersion: '24.1', plugin: 'os-wireguard' },
      handler: statusHandler,
    },
  ],
});
