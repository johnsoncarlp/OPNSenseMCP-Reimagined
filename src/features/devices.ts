// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Devices: the ARP table and lookups by name, MAC, interface and VLAN.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { DhcpLeaseResource } from '../resources/services/dhcp/leases.js';
import { ArpTableResource } from '../resources/network/arp.js';
import { HostwatchResource } from '../resources/network/hostwatch.js';
import { defineFeature } from './define.js';

export default defineFeature({
  name: 'devices',
  title: 'Devices (ARP and DHCP)',
  resources: ({ client }) => ({
    leases: new DhcpLeaseResource(client),
    arp: new ArpTableResource(client),
    hostwatch: new HostwatchResource(client),
  }),
  tools: [
    {
      name: 'find_device_by_name',
      description: 'Find devices by hostname pattern in the DHCP leases (ISC, Kea or dnsmasq)',
      inputSchema: {
        type: 'object',
        properties: {
          pattern: { 
            type: 'string', 
            description: 'Hostname pattern to search (case-insensitive)' 
          }
        },
        required: ['pattern']
      },
      writes: 'none',
      handler: async ({ res, args }) => {
        if (!args || !args.pattern) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'pattern parameter is required'
          );
        }

        try {
          const results = await res.leases.findByHostname(args.pattern as string);

          if (results.length === 0) {
            return {
              content: [{
                type: 'text',
                text: `No devices found matching pattern "${args.pattern}"`
              }]
            };
          }

          const formatted = results.map(lease => 
            res.leases.formatLease(lease)
          );

          return {
            content: [{
              type: 'text',
              text: `Found ${results.length} device(s):\n\n${formatted.join('\n')}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to search devices: ${error.message}`
          );
        }
      },
    },
    {
      name: 'find_device_by_mac',
      description: 'Find device by MAC address',
      inputSchema: {
        type: 'object',
        properties: {
          mac: { 
            type: 'string', 
            description: 'MAC address (with or without colons)' 
          }
        },
        required: ['mac']
      },
      writes: 'none',
      handler: async ({ res, args }) => {
        if (!args || !args.mac) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'mac parameter is required'
          );
        }

        try {
          const results = await res.leases.findByMac(args.mac as string);

          // No lease: hosts with a fixed address show up in host discovery only.
          let unchecked = '';
          const seen = results.length ? [] : await res.hostwatch.byMac(args.mac as string)
            .catch((e: any) => { unchecked = `. Host discovery could not be checked: ${e?.message ?? e}`; return []; });
          if (seen.length) {
            return { content: [{ type: 'text', text: seen.map(h => `${h.ip} (${h.mac}) on ${h.interface}, no DHCP lease${h.lastSeen ? `, last seen ${h.lastSeen}` : ''}`).join('\n') }] };
          }

          if (results.length === 0) {
            return {
              content: [{
                type: 'text',
                text: `No device found with MAC address "${args.mac}"${unchecked}`
              }]
            };
          }

          const formatted = results.map(lease => 
            res.leases.formatLease(lease)
          );

          return {
            content: [{
              type: 'text',
              text: formatted.join('\n')
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to search by MAC: ${error.message}`
          );
        }
      },
    },
    {
      name: 'list_discovered_hosts',
      description: 'Hosts seen on the network with MAC, address (IPv4 and IPv6), interface, manufacturer and, from OPNsense 26.1 on, when first and last seen. Also finds hosts without a DHCP lease.',
      inputSchema: {
        type: 'object',
        properties: {
          search: { type: 'string', description: 'Text in any column: address, MAC, manufacturer' },
          interface: { type: 'string', description: 'Only this interface: identifier (opt3), description (LAN) or device' },
          limit: { type: 'number', description: 'Hosts to return, last seen first (default 100, max 5000)' }
        }
      },
      writes: 'none',
      requires: { minVersion: '25.7.11' },
      json: ({ res, args }) => res.hostwatch.list(args),
    },
    {
      name: 'get_devices_by_interface',
      description: 'Group DHCP-leased devices by network interface',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      handler: async ({ res }) => {
        try {
          const byInterface = await res.leases.getLeasesByInterface();

          let output = 'Devices by Interface:\n\n';

          for (const [iface, devices] of byInterface) {
            output += `${iface}: ${devices.length} device(s)\n`;

            // Show first few devices per interface
            const preview = devices.slice(0, 3);
            for (const device of preview) {
              const hostname = device.hostname || 'Unknown';
              output += `  • ${hostname} (${device.address})\n`;
            }

            if (devices.length > 3) {
              output += `  ... and ${devices.length - 3} more\n`;
            }

            output += '\n';
          }

          return {
            content: [{
              type: 'text',
              text: output
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to group devices: ${error.message}`
          );
        }
      },
    },
    {
      name: 'list_arp_entries',
      description: 'List all ARP table entries',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      handler: async ({ res }) => {
        try {
          const entries = await res.arp.list();

          return {
            content: [{
              type: 'text',
              text: JSON.stringify(entries, null, 2)
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to list ARP entries: ${error.message}`
          );
        }
      },
    },
    {
      name: 'find_arp_by_ip',
      description: 'Find ARP entries by IP address or subnet',
      inputSchema: {
        type: 'object',
        properties: {
          ipPattern: {
            type: 'string',
            description: 'IP address, prefix, or subnet (e.g., "192.168.1", "192.168.1.0/24")'
          }
        },
        required: ['ipPattern']
      },
      writes: 'none',
      handler: async ({ res, args }) => {
        if (!args || !args.ipPattern) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'ipPattern parameter is required'
          );
        }

        try {
          const results = await res.arp.findByIp(args.ipPattern as string);

          if (results.length === 0) {
            return {
              content: [{
                type: 'text',
                text: `No ARP entries found for IP pattern "${args.ipPattern}"`
              }]
            };
          }

          return {
            content: [{
              type: 'text',
              text: `Found ${results.length} ARP entries:\n\n` +
                    results.map(entry => res.arp.formatEntry(entry)).join('\n')
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to search ARP by IP: ${error.message}`
          );
        }
      },
    },
    {
      name: 'find_arp_by_mac',
      description: 'Find ARP entries by MAC address',
      inputSchema: {
        type: 'object',
        properties: {
          macPattern: {
            type: 'string',
            description: 'MAC address or partial MAC (with or without colons)'
          }
        },
        required: ['macPattern']
      },
      writes: 'none',
      handler: async ({ res, args }) => {
        if (!args || !args.macPattern) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'macPattern parameter is required'
          );
        }

        try {
          const results = await res.arp.findByMac(args.macPattern as string);

          if (results.length === 0) {
            return {
              content: [{
                type: 'text',
                text: `No ARP entries found for MAC pattern "${args.macPattern}"`
              }]
            };
          }

          return {
            content: [{
              type: 'text',
              text: `Found ${results.length} ARP entries:\n\n` +
                    results.map(entry => res.arp.formatEntry(entry)).join('\n')
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to search ARP by MAC: ${error.message}`
          );
        }
      },
    },
    {
      name: 'find_arp_by_interface',
      description: 'Find ARP entries on specific interface',
      inputSchema: {
        type: 'object',
        properties: {
          interface: {
            type: 'string',
            description: 'Device (igc3), description (LAN) or identifier (opt1)'
          }
        },
        required: ['interface']
      },
      writes: 'none',
      handler: async ({ res, args }) => {
        if (!args || !args.interface) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'interface parameter is required'
          );
        }

        try {
          const results = await res.arp.findByInterface(args.interface as string);

          if (results.length === 0) {
            return {
              content: [{
                type: 'text',
                text: `No ARP entries found on interface "${args.interface}"`
              }]
            };
          }

          return {
            content: [{
              type: 'text',
              text: `Found ${results.length} ARP entries on ${args.interface}:\n\n` +
                    results.map(entry => res.arp.formatEntry(entry)).join('\n')
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to search ARP by interface: ${error.message}`
          );
        }
      },
    },
    {
      name: 'find_arp_by_hostname',
      description: 'Find ARP entries by hostname pattern. Names come from DNS (and ISC DHCP leases); for the names in Kea or Dnsmasq leases use find_device_by_name',
      inputSchema: {
        type: 'object',
        properties: {
          pattern: {
            type: 'string',
            description: 'Hostname pattern to search'
          }
        },
        required: ['pattern']
      },
      writes: 'none',
      handler: async ({ res, args }) => {
        if (!args || !args.pattern) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'pattern parameter is required'
          );
        }

        try {
          const results = await res.arp.findByHostname(args.pattern as string);

          if (results.length === 0) {
            return {
              content: [{
                type: 'text',
                text: `No ARP entries found with hostname pattern "${args.pattern}"`
              }]
            };
          }

          return {
            content: [{
              type: 'text',
              text: `Found ${results.length} ARP entries:\n\n` +
                    results.map(entry => res.arp.formatEntry(entry)).join('\n')
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to search ARP by hostname: ${error.message}`
          );
        }
      },
    },
    {
      name: 'get_arp_stats',
      description: 'Get ARP table statistics',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      handler: async ({ res }) => {
        try {
          const stats = await res.arp.getStats();

          return {
            content: [{
              type: 'text',
              text: `ARP Table Statistics:\n\n` +
                    `Total entries: ${stats.totalEntries}\n` +
                    `Dynamic entries: ${stats.dynamicEntries}\n` +
                    `Static entries: ${stats.staticEntries}\n` +
                    `Interfaces: ${stats.interfaces.join(', ')}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to get ARP stats: ${error.message}`
          );
        }
      },
    },
    {
      name: 'find_devices_on_vlan',
      description: 'Find devices on specific VLAN',
      inputSchema: {
        type: 'object',
        properties: {
          vlanTag: {
            type: 'string',
            description: 'VLAN tag number (e.g., "6" for DMZ)'
          }
        },
        required: ['vlanTag']
      },
      writes: 'none',
      handler: async ({ res, args }) => {
        if (!args || !args.vlanTag) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'vlanTag parameter is required'
          );
        }

        try {
          const results = await res.arp.findOnVlan(args.vlanTag as string);

          if (results.length === 0) {
            return {
              content: [{
                type: 'text',
                text: `No devices found on VLAN ${args.vlanTag}`
              }]
            };
          }

          return {
            content: [{
              type: 'text',
              text: `Found ${results.length} devices on VLAN ${args.vlanTag}:\n\n` +
                    results.map(entry => res.arp.formatEntry(entry)).join('\n')
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to find devices on VLAN: ${error.message}`
          );
        }
      },
    },
  ],
  mcpResources: [
    {
      uri: 'opnsense://arp',
      name: 'ARP Table',
      description: 'ARP table entries showing IP to MAC mappings',
      read: ({ res }) => res.arp.list(),
    },
  ],
});
