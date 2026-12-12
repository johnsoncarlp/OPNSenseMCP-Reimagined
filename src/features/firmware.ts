// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Firmware and boot environment snapshots.
import { resourceToolsHandler, statusHandler } from './shared.js';
import { defineFeature } from './define.js';

export default defineFeature({
  name: 'firmware',
  title: 'Firmware and snapshots',
  resources: () => ({}),
  tools: [
    {
      name: 'get_firmware_status',
      description: 'Installed OPNsense version and the updates found by the last update check (does not start a new check)',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { minVersion: '19.7' },
      handler: statusHandler,
    },
    {
      name: 'check_firmware_updates',
      description: "Refresh the update catalogue (runs in the background, about a minute); then read get_firmware_status or get_firmware_update_progress",
      inputSchema: {
        "type": "object",
        "properties": {}
      },
      writes: 'none',
      requires: { minVersion: '21.1.3' },
      handler: resourceToolsHandler,
    },
    {
      name: 'update_firmware',
      description: "Install pending minor updates (not major upgrades). Services restart and the firewall may reboot: take a snapshot first (create_snapshot) and follow with get_firmware_update_progress.",
      inputSchema: {
        "type": "object",
        "properties": {}
      },
      writes: 'firewall',
      requires: { minVersion: '21.1.3' },
      handler: resourceToolsHandler,
    },
    {
      name: 'get_firmware_update_progress',
      description: "Progress of the running or last update check/update: running, done, reboot or error, with the end of the log",
      inputSchema: {
        "type": "object",
        "properties": {
          "lines": {
            "type": "number",
            "description": "Log lines to return (default 30)"
          }
        }
      },
      writes: 'none',
      requires: { minVersion: '19.7' },
      handler: resourceToolsHandler,
    },
    {
      name: 'list_snapshots',
      description: "ZFS boot-environment snapshots (name, created, size, which one is active)",
      inputSchema: {
        "type": "object",
        "properties": {}
      },
      writes: 'none',
      requires: { minVersion: '24.7.3' },
      handler: resourceToolsHandler,
    },
    {
      name: 'create_snapshot',
      description: "Create a ZFS boot-environment snapshot, e.g. before an update, to boot back into if it goes wrong",
      inputSchema: {
        "type": "object",
        "properties": {
          "name": {
            "type": "string",
            "description": "Name (default mcp-<date>)"
          },
          "note": {
            "type": "string",
            "description": "Note"
          }
        }
      },
      writes: 'firewall',
      requires: { minVersion: '24.7.3' },
      handler: resourceToolsHandler,
    },
    {
      name: 'delete_snapshot',
      description: "Delete a boot-environment snapshot (never the active one)",
      inputSchema: {
        "type": "object",
        "properties": {
          "snapshot": {
            "type": "string",
            "description": "Snapshot name or uuid"
          }
        },
        "required": [
          "snapshot"
        ]
      },
      writes: 'firewall',
      requires: { minVersion: '24.7.3' },
      handler: resourceToolsHandler,
    },
  ],
});
