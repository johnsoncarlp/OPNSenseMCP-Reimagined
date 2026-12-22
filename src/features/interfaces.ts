// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Interfaces, interface configuration and interface groups.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import InterfaceConfigResource from '../resources/network/interfaces.js';
import { InterfaceGroupResource } from '../resources/firewall/interface-group.js';
import { VlanResource } from '../resources/vlan.js';
import { StatusResource } from '../resources/diagnostics/status.js';
import { TrafficResource } from '../resources/diagnostics/traffic.js';
import { defineFeature, required } from './define.js';

export default defineFeature({
  name: 'interfaces',
  title: 'Interfaces and interface groups',
  resources: ({ client }) => ({
    groups: new InterfaceGroupResource(client),
    vlans: new VlanResource(client),
    interfaces: new InterfaceConfigResource(client),
    status: new StatusResource(client),
    traffic: new TrafficResource(client),
  }),
  tools: [
    {
      name: 'list_interface_groups',
      description: 'List firewall interface groups and their member interfaces. A rule on one group is evaluated after floating rules and before rules on a member interface.',
      inputSchema: {
        type: 'object',
        properties: {
          search: { type: 'string', description: 'Filter by group name or description' }
        }
      },
      writes: 'none',
      requires: { minVersion: '23.7' },
      handler: async ({ res, args }) => {
        const groups = await res.groups.list((args?.search as string) || '');
        return {
          content: [{
            type: 'text',
            text: JSON.stringify(groups, null, 2)
          }]
        };
      },
    },
    {
      name: 'get_interfaces',
      description: 'Network devices by name, with their interface: ports, LAGGs and VLANs. For addresses and state use interface_list_overview.',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { minVersion: '22.1.4' },  // interfaces/vlan_settings
      handler: async ({ res }) => {
        const interfaces = await res.vlans.getAvailableInterfaces();
        return {
          content: [{
            type: 'text',
            text: JSON.stringify(interfaces, null, 2)
          }]
        };
      },
    },
    {
      name: 'reload_interface',
      description: "Reconfigure one interface like Interfaces > Overview > Reload; a DHCP interface asks for a new lease. Connections through it drop briefly.",
      inputSchema: {
        "type": "object",
        "properties": {
          "interface": {
            "type": "string",
            "description": "Identifier (wan, opt1), name (PrimaryWAN) or device"
          }
        },
        "required": [
          "interface"
        ]
      },
      writes: 'firewall',
      level: 'operate',
      requires: { minVersion: '24.1' },
      json: async ({ res, args }) => res.status.reloadInterface(required(args, 'interface')),
    },
    {
      name: 'interface_list_overview',
      description: 'List all network interfaces with their overview',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      handler: async ({ res }) => {
        try {
          const interfaces = await res.interfaces.listOverview();

          const formatted = interfaces.map(iface => {
            const ipv4 = iface.ipaddr ? `${iface.ipaddr}/${iface.subnet || ''}` : null;
            const ipv6 = iface.ipaddr6 ? `${iface.ipaddr6}/${iface.subnet6 || ''}` : null;
            const addrs = [ipv4, ipv6].filter(Boolean).join(', ') || 'no IP';
            return `${iface.name}: ${iface.device} - ${iface.status} (${addrs})`;
          });

          return {
            content: [{
              type: 'text',
              text: `Found ${interfaces.length} interface(s):\n\n${formatted.join('\n')}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to list interfaces: ${error.message}`
          );
        }
      },
    },
    {
      name: 'get_interface_statistics',
      description: 'Error, drop and traffic counters per interface: the first thing to check when a link is slow or drops out. They are totals since boot, so call twice to see whether errors still increase. OPNsense gives drops for outgoing packets only.',
      inputSchema: {
        type: 'object',
        properties: { interface: { type: 'string', description: 'Only this interface: device (igc0) or name (LAN)' } }
      },
      writes: 'none',
      json: ({ res, args }) => res.traffic.statistics((args.interface as string) || undefined),
    },
    {
      name: 'get_interface_traffic',
      description: 'Bandwidth in use now per interface, in Mbit/s and packets per second. Takes a few seconds: it compares two readings.',
      inputSchema: {
        type: 'object',
        properties: {
          interface: { type: 'string', description: 'Only this interface: identifier (lan), name (LAN) or device (igc0)' },
          seconds: { type: 'number', description: 'Time between the readings, 1-30 (default 3)' }
        }
      },
      writes: 'none',
      requires: { minVersion: '20.7.6' },
      json: ({ res, args }) => res.traffic.live((args.interface as string) || undefined, (args.seconds as number) || undefined),
    },
    {
      name: 'interface_get_config',
      description: 'Get an assigned interface\'s settings (enable, block private/bogon networks, address type, MTU) from Interfaces > Assignments',
      inputSchema: {
        type: 'object',
        properties: {
          interfaceName: { type: 'string', description: 'Identifier (lan, opt3), description (IoT) or device (vlan0.200)' }
        },
        required: ['interfaceName']
      },
      writes: 'none',
      requires: { minVersion: '26.7' },  // interfaces/assignment (per-interface settings such as blockpriv)
      handler: async ({ res, args }) => {
        if (!args?.interfaceName) {
          throw new McpError(ErrorCode.InvalidRequest, 'interfaceName parameter is required');
        }
        try {
          const config = await res.interfaces.getInterfaceConfig(args.interfaceName as string);
          return {
            content: [{
              type: 'text',
              text: config ? JSON.stringify(config, null, 2) : `Interface ${args.interfaceName} not found`
            }]
          };
        } catch (error: any) {
          throw new McpError(ErrorCode.InternalError, `Failed to get interface config: ${error.message}`);
        }
      },
    },
    {
      name: 'interface_update_config',
      description: 'Change settings of one assigned interface. Applying reconfigures the interface, which can briefly interrupt traffic on it. Refuses if other interface changes are pending; does nothing if already set.',
      inputSchema: {
        type: 'object',
        properties: {
          interfaceName: { type: 'string', description: 'Identifier (opt3), description (IoT) or device' },
          blockpriv: { type: 'string', enum: ['0', '1'], description: '1 blocks RFC1918 source addresses' },
          blockbogons: { type: 'string', enum: ['0', '1'], description: '1 blocks bogon source addresses' },
          enable: { type: 'string', enum: ['0', '1'], description: '0 disables the interface' },
          descr: { type: 'string', description: 'Description' },
          mtu: { type: 'string', description: 'MTU (576-65535), empty for default' }
        },
        required: ['interfaceName']
      },
      writes: 'firewall',
      requires: { minVersion: '26.7' },  // interfaces/assignment (per-interface settings such as blockpriv)
      handler: async ({ res, args }) => {
        if (!args?.interfaceName) {
          throw new McpError(ErrorCode.InvalidRequest, 'interfaceName parameter is required');
        }
        const change: Record<string, string> = {};
        for (const key of InterfaceConfigResource.UPDATABLE) {
          if (args[key] !== undefined) change[key] = String(args[key]);
        }
        if (!Object.keys(change).length) {
          throw new McpError(ErrorCode.InvalidRequest,
            `Nothing to change; give one of ${InterfaceConfigResource.UPDATABLE.join(', ')}`);
        }
        try {
          const result = await res.interfaces.updateInterfaceConfig(args.interfaceName as string, change);
          return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
        } catch (error: any) {
          throw new McpError(ErrorCode.InternalError, `interface_update_config failed: ${error.message}`);
        }
      },
    },
  ],
  mcpResources: [
    {
      uri: 'opnsense://interfaces',
      name: 'Network Interfaces',
      description: 'Available network interfaces',
      read: ({ res }) => res.vlans.getAvailableInterfaces(),
    },
  ],
});
