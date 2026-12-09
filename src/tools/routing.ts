// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Gateways, gateway groups and routes.
// Moved verbatim from src/index.ts (#29): definitions from ListTools, handlers
// from the CallTool switch, with `this` (the server) now `ctx`.
import { resourceToolsHandler } from './shared.js';
import type { ToolEntry } from './types.js';

export const routingTools: ToolEntry[] = [
  {
    definition: {
      name: 'list_gateways',
      description: "Gateways with their configuration (address, monitor IP, priority, weight, default, disabled) and live status",
      inputSchema: {
        "type": "object",
        "properties": {}
      }
    },
    handler: resourceToolsHandler,
  },
  {
    definition: {
      name: 'update_gateway',
      description: "Change a gateway's settings (disable/enable, monitor IP, priority, weight, thresholds) and apply. Changing the default gateway or disabling a WAN gateway can cut Internet access.",
      inputSchema: {
        "type": "object",
        "properties": {
          "gateway": {
            "type": "string",
            "description": "Gateway name or uuid"
          },
          "disabled": {
            "type": "boolean",
            "description": "Disable (true) or enable (false) the gateway"
          },
          "monitor": {
            "type": "string",
            "description": "Monitor IP dpinger pings ('' = the gateway itself)"
          },
          "monitorDisable": {
            "type": "boolean",
            "description": "Turn gateway monitoring off"
          },
          "priority": {
            "type": "number",
            "description": "Priority, lower wins (1-255)"
          },
          "weight": {
            "type": "number",
            "description": "Weight in a load-balancing group (1-5)"
          },
          "forceDown": {
            "type": "boolean",
            "description": "Mark the gateway down regardless of monitoring"
          },
          "defaultGateway": {
            "type": "boolean",
            "description": "Use as default gateway"
          },
          "description": {
            "type": "string",
            "description": "Description"
          },
          "latencyLow": {
            "type": "number",
            "description": "Latency warning threshold, ms"
          },
          "latencyHigh": {
            "type": "number",
            "description": "Latency down threshold, ms"
          },
          "lossLow": {
            "type": "number",
            "description": "Loss warning threshold, %"
          },
          "lossHigh": {
            "type": "number",
            "description": "Loss down threshold, %"
          }
        },
        "required": [
          "gateway"
        ]
      }
    },
    handler: resourceToolsHandler,
  },
  {
    definition: {
      name: 'list_gateway_groups',
      description: "Gateway groups (failover/load balancing) with their tiers and trigger",
      inputSchema: {
        "type": "object",
        "properties": {}
      }
    },
    handler: resourceToolsHandler,
  },
  {
    definition: {
      name: 'create_gateway_group',
      description: "Create a gateway group for failover or load balancing and apply",
      inputSchema: {
        "type": "object",
        "properties": {
          "name": {
            "type": "string",
            "description": "Group name"
          },
          "tiers": {
            "type": "array",
            "items": {
              "type": "array",
              "items": {
                "type": "string"
              }
            },
            "description": "Gateway names per tier: [[tier 1 ...], [tier 2 ...]] (up to 5). Same tier = load balance, later tier = failover."
          },
          "trigger": {
            "type": "string",
            "enum": [
              "down",
              "downloss",
              "downlatency",
              "downlosslatency"
            ],
            "description": "When a member counts as down (default down)"
          },
          "poolOptions": {
            "type": "string",
            "enum": [
              "",
              "round-robin",
              "round-robin sticky-address"
            ],
            "description": "Load-balancing pool option"
          },
          "description": {
            "type": "string",
            "description": "Description"
          }
        },
        "required": [
          "name",
          "tiers"
        ]
      }
    },
    handler: resourceToolsHandler,
  },
  {
    definition: {
      name: 'update_gateway_group',
      description: "Change a gateway group (tiers, trigger, pool options, description) and apply",
      inputSchema: {
        "type": "object",
        "properties": {
          "group": {
            "type": "string",
            "description": "Group name or uuid"
          },
          "name": {
            "type": "string",
            "description": "Group name"
          },
          "tiers": {
            "type": "array",
            "items": {
              "type": "array",
              "items": {
                "type": "string"
              }
            },
            "description": "Gateway names per tier: [[tier 1 ...], [tier 2 ...]] (up to 5). Same tier = load balance, later tier = failover."
          },
          "trigger": {
            "type": "string",
            "enum": [
              "down",
              "downloss",
              "downlatency",
              "downlosslatency"
            ],
            "description": "When a member counts as down (default down)"
          },
          "poolOptions": {
            "type": "string",
            "enum": [
              "",
              "round-robin",
              "round-robin sticky-address"
            ],
            "description": "Load-balancing pool option"
          },
          "description": {
            "type": "string",
            "description": "Description"
          }
        },
        "required": [
          "group"
        ]
      }
    },
    handler: resourceToolsHandler,
  },
  {
    definition: {
      name: 'delete_gateway_group',
      description: "Delete a gateway group and apply. Rules that use it as gateway stop policy routing.",
      inputSchema: {
        "type": "object",
        "properties": {
          "group": {
            "type": "string",
            "description": "Group name or uuid"
          }
        },
        "required": [
          "group"
        ]
      }
    },
    handler: resourceToolsHandler,
  },
  {
    definition: {
      name: 'list_routes',
      description: "The firewall's routing table as the kernel has it (all routes, including dynamic and directly connected ones)",
      inputSchema: {
        "type": "object",
        "properties": {
          "family": {
            "type": "string",
            "enum": [
              "ipv4",
              "ipv6"
            ],
            "description": "Only IPv4 or IPv6"
          },
          "interface": {
            "type": "string",
            "description": "Only routes on this interface (name or device)"
          },
          "destination": {
            "type": "string",
            "description": "Only destinations containing this text"
          }
        }
      }
    },
    handler: resourceToolsHandler,
  },
  {
    definition: {
      name: 'delete_route',
      description: "Remove one route from the kernel routing table (not from the configuration; a static route comes back on the next reload). Use the exact destination and gateway from list_routes.",
      inputSchema: {
        "type": "object",
        "properties": {
          "destination": {
            "type": "string",
            "description": "Destination as list_routes shows it"
          },
          "gateway": {
            "type": "string",
            "description": "Gateway as list_routes shows it"
          },
          "family": {
            "type": "string",
            "enum": [
              "ipv4",
              "ipv6"
            ],
            "description": "Default ipv4"
          }
        },
        "required": [
          "destination",
          "gateway"
        ]
      }
    },
    handler: resourceToolsHandler,
  },
];
