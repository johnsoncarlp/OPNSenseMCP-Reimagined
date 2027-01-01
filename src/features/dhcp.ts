// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson
// Copyright (c) 2026 Mathias Rangger

// Tools: DHCP: Kea subnets, leases and reservations; DHCP leases; Dnsmasq DHCP ranges.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { DnsmasqResource } from '../resources/services/dhcp/dnsmasq.js';
import { KeaDhcpResource } from '../resources/services/dhcp/kea.js';
import { DhcpLeaseResource } from '../resources/services/dhcp/leases.js';
import { defineFeature } from './define.js';

export default defineFeature({
  name: 'dhcp',
  title: 'DHCP (Kea and Dnsmasq)',
  resources: ({ client }) => ({
    kea: new KeaDhcpResource(client),
    leases: new DhcpLeaseResource(client),
    dnsmasq: new DnsmasqResource(client),
  }),
  tools: [
    {
      name: 'list_kea_subnets',
      description: 'List Kea DHCPv4 subnets (uuid, CIDR, pools, router, DNS)',
      inputSchema: {
        type: 'object',
        properties: {
          search: { type: 'string', description: 'Filter by text' }
        }
      },
      writes: 'none',
      requires: { minVersion: '24.1' },
      handler: async ({ res, args }) => {
        const subnets = await res.kea.listSubnets((args?.search as string) || '');
        return {
          content: [{
            type: 'text',
            text: JSON.stringify(subnets, null, 2)
          }]
        };
      },
    },
    {
      name: 'list_kea_leases',
      description: 'List current DHCPv4 leases from Kea: address, MAC, hostname, interface, expiry, whether reserved',
      inputSchema: {
        type: 'object',
        properties: {
          search: { type: 'string', description: 'Match address, MAC or hostname' },
          interface: { type: 'string', description: 'Only leases on this interface (identifier such as opt3, or its description)' }
        }
      },
      writes: 'none',
      requires: { minVersion: '24.1' },
      handler: async ({ res, args }) => {
        const leases = await res.kea.listLeases({
          search: args?.search as string | undefined,
          interface: args?.interface as string | undefined,
        });
        return { content: [{ type: 'text', text: JSON.stringify(leases, null, 2) }] };
      },
    },
    {
      name: 'list_kea_reservations',
      description: 'List Kea DHCPv4 host reservations (static IP per MAC)',
      inputSchema: {
        type: 'object',
        properties: {
          search: { type: 'string', description: 'Filter by IP, MAC, hostname or description' },
          subnet: { type: 'string', description: 'Only this subnet (uuid or CIDR)' }
        }
      },
      writes: 'none',
      requires: { minVersion: '24.1' },
      handler: async ({ res, args }) => {
        const reservations = await res.kea.listReservations(
          (args?.search as string) || '',
          args?.subnet as string | undefined
        );
        return {
          content: [{
            type: 'text',
            text: JSON.stringify(reservations, null, 2)
          }]
        };
      },
    },
    {
      name: 'create_kea_reservation',
      description: 'Reserve an IPv4 address for a MAC in Kea DHCPv4 and apply. The subnet is the one containing the IP unless given. Refuses an IP or MAC already reserved in that subnet.',
      inputSchema: {
        type: 'object',
        properties: {
          ip: { type: 'string', description: 'IPv4 address to reserve' },
          mac: { type: 'string', description: 'Client MAC address' },
          hostname: { type: 'string', description: 'Hostname handed to the client' },
          description: { type: 'string', description: 'Description' },
          subnet: { type: 'string', description: 'Subnet uuid or CIDR (default: the subnet containing ip)' }
        },
        required: ['ip', 'mac']
      },
      writes: 'firewall',
      requires: { minVersion: '24.1' },
      handler: async ({ res, args }) => {
        if (!args || !args.ip || !args.mac) {
          throw new McpError(ErrorCode.InvalidRequest, 'ip and mac are required');
        }
        try {
          const result = await res.kea.createReservation({
            ip: args.ip as string,
            mac: args.mac as string,
            hostname: args.hostname as string | undefined,
            description: args.description as string | undefined,
            subnet: args.subnet as string | undefined
          });
          return {
            content: [{
              type: 'text',
              text: result.dryRun
                ? `DRY RUN: would have reserved ${args.ip} for ${args.mac} in ${result.subnet}; nothing was sent`
                : `Reserved ${args.ip} for ${args.mac} in ${result.subnet} (uuid ${result.uuid}); Kea reconfigured`
            }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
    },
    {
      name: 'delete_kea_reservation',
      description: 'Delete a Kea DHCPv4 reservation by uuid, IP or MAC (must match exactly one) and apply',
      inputSchema: {
        type: 'object',
        properties: {
          reservation: { type: 'string', description: 'Reservation uuid, reserved IP or MAC' }
        },
        required: ['reservation']
      },
      writes: 'firewall',
      requires: { minVersion: '24.1' },
      handler: async ({ res, args }) => {
        if (!args || !args.reservation) {
          throw new McpError(ErrorCode.InvalidRequest, 'reservation is required');
        }
        try {
          const { deleted, dryRun } = await res.kea.deleteReservation(args.reservation as string);
          return {
            content: [{
              type: 'text',
              text: (dryRun ? 'DRY RUN: would have deleted' : 'Deleted') +
                ` reservation ${deleted.ip} / ${deleted.mac} (${deleted.hostname || deleted.description || deleted.uuid}) in ${deleted.subnet}`
            }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InvalidRequest, error.message);
        }
      },
    },
    {
      name: 'list_dhcp_leases',
      description: 'List DHCPv4 leases from every DHCP server the firewall runs (ISC, Kea, dnsmasq), merged',
      inputSchema: {
        type: 'object',
        properties: {
          interface: { 
            type: 'string', 
            description: 'Only leases on this interface: identifier (opt3), description (IoT) or device' 
          }
        }
      },
      writes: 'none',
      handler: async ({ res, args }) => {
        try {
          const filtered = args?.interface
            ? await res.leases.getInterfaceLeases(args.interface as string)
            : await res.leases.listLeases();

          // Format for display
          const formatted = filtered.map(lease => ({
            hostname: lease.hostname || 'Unknown Device',
            ip: lease.address,
            mac: lease.hwaddr,
            interface: lease.if,
            state: lease.state,
            starts: lease.starts,
            ends: lease.ends,
            deviceInfo: res.leases.getDeviceInfo(lease)
          }));

          return {
            content: [{
              type: 'text',
              text: JSON.stringify(formatted, null, 2)
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to list DHCP leases: ${error.message}`
          );
        }
      },
    },
    {
      name: 'list_dnsmasq_ranges',
      description: 'Dnsmasq DHCP ranges: the interface, first and last address (or IPv6 prefix), lease time, domain and tag of each. Leases are in list_dhcp_leases.',
      inputSchema: {
        type: 'object',
        properties: { search: { type: 'string', description: 'Only ranges with this text in any column: interface, address, domain, description' } }
      },
      writes: 'none',
      requires: { minVersion: '25.1.6' },  // dnsmasq/settings/searchRange
      json: ({ res, args }) => res.dnsmasq.listRanges((args.search as string) || ''),
    },
  ],
  mcpResources: [
    {
      uri: 'opnsense://dhcp/leases',
      name: 'DHCP Leases',
      description: 'Current DHCP leases',
      read: ({ res }) => res.leases.listLeases(),
    },
  ],
});
