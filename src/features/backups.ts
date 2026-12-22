// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Configuration backups.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { BackupManager } from '../resources/backup/manager.js';
import { defineFeature } from './define.js';

export default defineFeature({
  name: 'backups',
  title: 'Backups',
  resources: ({ client }) => ({
    backups: process.env.BACKUP_ENABLED !== 'false' ? new BackupManager(client, process.env.BACKUP_PATH) : null,
    // The firewall's own history needs no local copies.
    history: new BackupManager(client, process.env.BACKUP_PATH),
  }),
  tools: [
    {
      name: 'create_backup',
      description: 'Download the current OPNsense config.xml and keep a copy on this machine (BACKUP_PATH, default ~/.opnsense-mcp/backups). The file contains secrets.',
      inputSchema: {
        type: 'object',
        properties: {
          description: { type: 'string', description: 'Backup description' }
        }
      },
      writes: 'local',
      level: 'admin',
      requires: { minVersion: '23.7.6' },  // core/backup/backups, download, revert_backup
      handler: async ({ res, args }) => {
        if (!res.backups) {
          throw new McpError(
            ErrorCode.InternalError,
            'Backup manager not enabled.'
          );
        }

        try {
          const backup = await res.backups.createBackup({
            description: args?.description as string || 'Manual backup from Claude'
          });
          return {
            content: [{
              type: 'text',
              text: `Saved the current configuration to ${backup.path} (${backup.size} bytes, ${backup.time}).`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
    {
      name: 'list_backups',
      description: 'List the firewall config history (one revision per config change; restorable with restore_backup) and the local copies made by create_backup',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { minVersion: '23.7.6' },  // core/backup/backups, download, revert_backup
      handler: async ({ res }) => {
        if (!res.backups) {
          throw new McpError(
            ErrorCode.InternalError,
            'Backup manager not enabled.'
          );
        }

        const backups = {
          firewallHistory: await res.backups.listRevisions(),
          local: res.backups.listLocal()
        };
        return {
          content: [{
            type: 'text',
            text: JSON.stringify(backups, null, 2)
          }]
        };
      },
    },
    {
      name: 'diff_backups',
      description: 'What changed in the firewall configuration between two config history revisions (list_backups), as a unified diff of config.xml. Without arguments: the last change. The newest revision is the configuration in use. Secret values are blanked, including keys that span lines. A change inside a value that spans lines, such as custom options, shows as [REDACTED] when the diff holds none of its tags.',
      inputSchema: {
        type: 'object',
        properties: {
          from: { type: 'string', description: 'The older revision id (default: the one before to)' },
          to: { type: 'string', description: 'The newer revision id (default: the newest, which is the configuration in use)' },
          limit: { type: 'number', description: 'Most diff lines to return (default 400)' },
        },
      },
      writes: 'none',
      level: 'admin',
      requires: { minVersion: '23.7.6' },  // core/backup/diff
      json: async ({ res, args }) => res.history.diffRevisions({ from: args?.from as string | undefined, to: args?.to as string | undefined, limit: args?.limit as number | undefined }),
    },
    {
      name: 'restore_backup',
      description: 'Revert the firewall configuration to a config history revision from list_backups. Rewrites config.xml only: services keep running with their current settings until reconfigured or the firewall reboots. Local copies cannot be restored over the API.',
      inputSchema: {
        type: 'object',
        properties: {
          backupId: { type: 'string', description: 'Config history id from list_backups, e.g. config-1796493216.16.xml' }
        },
        required: ['backupId']
      },
      writes: 'firewall',
      level: 'admin',
      requires: { minVersion: '23.7.6' },  // core/backup/backups, download, revert_backup
      handler: async ({ res, args }) => {
        if (!res.backups) {
          throw new McpError(
            ErrorCode.InternalError,
            'Backup manager not enabled.'
          );
        }

        if (!args || !args.backupId) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'backupId parameter is required'
          );
        }

        try {
          const { reverted, dryRun } = await res.backups.revertToRevision(args.backupId as string);
          return {
            content: [{
              type: 'text',
              text: dryRun
                ? `DRY RUN: would have reverted the configuration to ${reverted.id} (${reverted.time}); nothing was sent`
                : `Reverted the configuration to ${reverted.id} (${reverted.time}: ${reverted.description}). ` +
                  'Only config.xml changed: apply the affected sections (or reboot) for running services to pick it up.'
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            error.message
          );
        }
      },
    },
  ],
});
