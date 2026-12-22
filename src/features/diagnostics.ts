// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Status and diagnostics: gateway status, ping, traceroute, WireGuard status.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { StatusResource } from '../resources/diagnostics/status.js';
import { TrafficResource } from '../resources/diagnostics/traffic.js';
import { WireGuardResource } from '../resources/services/vpn/wireguard.js';
import { defineFeature } from './define.js';

function host(args: Record<string, unknown>): string {
  if (!args.host) throw new McpError(ErrorCode.InvalidRequest, 'host parameter is required');
  return args.host as string;
}

export default defineFeature({
  name: 'diagnostics',
  title: 'Status and diagnostics',
  plugins: {
    // WireGuard moved from the os-wireguard plugin into core in 24.1.
    'os-wireguard': '/wireguard/general/get',
  },
  resources: ({ client }) => ({
    status: new StatusResource(client),
    traffic: new TrafficResource(client),
    wireguard: new WireGuardResource(client),
  }),
  tools: [
    {
      name: 'get_gateway_status',
      description: 'Status of every gateway as dpinger sees it: online/offline, packet loss, latency, monitor address',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { minVersion: '20.7.4' },
      json: ({ res }) => res.status.gateways(),
    },
    {
      name: 'ping_host',
      description: 'Ping a host from the firewall for a few seconds and return sent/received/loss and round-trip times. Runs a job on the firewall (operator role); changes no settings.',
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
      writes: 'local',
      level: 'operate',
      requires: { minVersion: '23.1.6' },
      json: async ({ res, args }) => res.status.ping(host(args), {
        seconds: args.seconds as number | undefined,
        family: args.family as 'ip' | 'ip6' | undefined,
        sourceAddress: args.sourceAddress as string | undefined,
      }),
    },
    {
      name: 'traceroute_host',
      description: 'Traceroute from the firewall to a host. Runs a job on the firewall (operator role); changes no settings; can take up to a minute.',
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
      writes: 'local',
      level: 'operate',
      requires: { minVersion: '23.1.7' },
      json: async ({ res, args }) => res.status.traceroute(host(args), {
        ipproto: args.ipproto as 'inet' | 'inet6' | undefined,
        protocol: args.protocol as 'udp' | 'icmp' | undefined,
        sourceAddress: args.sourceAddress as string | undefined,
      }),
    },
    {
      name: 'port_probe',
      description: 'Test from the firewall whether a TCP port accepts connections. Sends no data; runs a job on the firewall (operator role) and changes no settings; a closed or filtered port can take 10 seconds.',
      inputSchema: {
        type: 'object',
        properties: {
          host: { type: 'string', description: 'Hostname or address' },
          port: { type: 'number', description: 'TCP port' },
          ipproto: { type: 'string', enum: ['inet', 'inet6'], description: 'IPv4 (default) or IPv6' },
          sourceAddress: { type: 'string', description: 'Send from this firewall address, e.g. to test from that VLAN' }
        },
        required: ['host', 'port']
      },
      writes: 'local',
      level: 'operate',
      requires: { minVersion: '23.1.7' },
      json: async ({ res, args }) => res.status.portProbe(host(args), args.port as number, {
        ipproto: args.ipproto as 'inet' | 'inet6' | undefined,
        sourceAddress: args.sourceAddress as string | undefined,
      }),
    },
    {
      name: 'get_top_talkers',
      description: 'Hosts using the most bandwidth now, per interface, with the addresses they talk to (a 2 second sample)',
      inputSchema: {
        type: 'object',
        properties: {
          interface: { type: 'string', description: 'Only this interface: identifier (lan), name (LAN) or device. Default: all' },
          limit: { type: 'number', description: 'Hosts per interface (default 10, max 200)' }
        }
      },
      writes: 'none',
      requires: { minVersion: '20.7.6' },
      json: ({ res, args }) => res.traffic.topTalkers((args.interface as string) || undefined, (args.limit as number) || undefined),
    },
    {
      name: 'get_wireguard_status',
      description: 'WireGuard instances, peers and live handshake status (private keys are never returned)',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { minVersion: '24.1', plugin: 'os-wireguard' },
      json: ({ res }) => res.wireguard.overview(),
    },
  ],
});
