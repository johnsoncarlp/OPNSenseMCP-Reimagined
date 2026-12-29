// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Firmware and boot environment snapshots.
import { FirmwareResource } from '../resources/system/firmware.js';
import { StatusResource } from '../resources/diagnostics/status.js';
import { defineFeature, required } from './define.js';

export default defineFeature({
  name: 'firmware',
  title: 'Firmware and snapshots',
  resources: ({ client }) => ({
    firmware: new FirmwareResource(client),
    status: new StatusResource(client),
  }),
  tools: [
    {
      name: 'get_firmware_status',
      description: 'Installed OPNsense version and the updates found by the last update check (does not start a new check). updatesAvailable is null when that is unknown: no check has run yet, or the last one failed (see statusMessage).',
      inputSchema: { type: 'object', properties: {} },
      writes: 'none',
      requires: { minVersion: '19.7' },
      json: ({ res }) => res.status.firmware(),
    },
    {
      name: 'check_firmware_updates',
      description: "Refresh the update catalogue (runs in the background on the firewall, about a minute; operator role); then read get_firmware_status or get_firmware_update_progress",
      inputSchema: {
        "type": "object",
        "properties": {}
      },
      writes: 'local',
      level: 'operate',
      requires: { minVersion: '21.1.3' },
      json: ({ res }) => res.firmware.check(),
    },
    {
      name: 'update_firmware',
      description: "Install pending minor updates (not major upgrades). Services restart and the firewall may reboot: take a snapshot first (create_snapshot) and follow with get_firmware_update_progress.",
      inputSchema: {
        "type": "object",
        "properties": {}
      },
      writes: 'firewall',
      level: 'admin',
      requires: { minVersion: '21.1.3' },
      json: ({ res }) => res.firmware.update(),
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
      json: ({ res, args }) => res.firmware.progress(args.lines as number | undefined),
    },
    {
      name: 'list_snapshots',
      description: "ZFS boot-environment snapshots (name, created, size, note, which one is active)",
      inputSchema: {
        "type": "object",
        "properties": {}
      },
      writes: 'none',
      requires: { minVersion: '24.7.3' },
      json: ({ res }) => res.firmware.listSnapshots(),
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
            "description": "Note (kept from OPNsense 26.1 on)"
          }
        }
      },
      writes: 'firewall',
      requires: { minVersion: '24.7.3' },
      json: ({ res, args }) => res.firmware.createSnapshot(args.name as string | undefined, args.note as string | undefined),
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
      json: async ({ res, args }) => res.firmware.deleteSnapshot(required(args, 'snapshot')),
    },
  ],
});
