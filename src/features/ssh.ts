// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Shell commands over SSH (needs SSH credentials).
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import { defineFeature } from './define.js';

export default defineFeature({
  name: 'ssh',
  title: 'Shell over SSH (needs SSH credentials)',
  // null when SSH is not configured; the `ssh` gate then refuses the call first.
  resources: ({ ssh }) => ({ ssh }),
  tools: [
    {
      name: 'ssh_execute',
      description: 'Run one allowlisted command (configctl, pfctl, cat, cp, service, ...) via SSH on OPNsense. No pipes, redirection, chaining or wildcards; use ssh_batch_execute for several commands',
      inputSchema: {
        type: 'object',
        properties: {
          command: { 
            type: 'string', 
            description: 'Command to execute via SSH' 
          },
          timeout: { 
            type: 'number', 
            description: 'Timeout in milliseconds',
            default: 30000
          },
          sudo: {
            type: 'boolean',
            description: 'Execute command with sudo',
            default: false
          }
        },
        required: ['command']
      },
      writes: 'ssh',
      level: 'admin',
      requires: { ssh: true },
      handler: async ({ res, args }) => {
        if (!args || !args.command) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'command parameter is required'
          );
        }

        try {
          const result = await res.ssh!.execute(
            args.command as string,
            {
              timeout: args.timeout as number,
              sudo: args.sudo as boolean
            }
          );

          return {
            content: [{
              type: 'text',
              text: result.success ? 
                `✅ SSH Command executed successfully (exit code: ${result.exitCode}):\n${result.stdout}\n${result.stderr ? `\nStderr:\n${result.stderr}` : ''}` :
                `❌ SSH Command failed (exit code: ${result.exitCode}):\n${result.stderr || 'No error output'}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to execute SSH command: ${error.message}`
          );
        }
      },
    },
    {
      name: 'ssh_reload_firewall',
      description: 'Reload firewall rules via SSH',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'firewall',
      level: 'operate',
      requires: { ssh: true },
      handler: async ({ res }) => {
        try {
          // configctl filter reload regenerates the ruleset and loads it.
          // No separate `pfctl -f /tmp/rules.debug`: that could load a
          // stale file if the reload failed partway or ran asynchronously.
          const result = await res.ssh!.execute('configctl filter reload');
          const output = [result.stdout, result.stderr].filter(Boolean).join('\n').trim();

          return {
            content: [{
              type: 'text',
              text: result.dryRun
                ? `DRY RUN: nothing was sent to the firewall. Would have reloaded the firewall via SSH:\n${result.stdout}`
                : result.success
                  ? `✅ Firewall reloaded via SSH (configctl filter reload)${output ? `:\n${output}` : ''}`
                  : `❌ Failed to reload firewall: ${output || `exit code ${result.exitCode}`}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to reload firewall via SSH: ${error.message}`
          );
        }
      },
    },
    {
      name: 'ssh_show_routing',
      description: 'Show routing table via SSH',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { ssh: true },
      handler: async ({ res }) => {
        try {
          const result = await res.ssh!.getRoutingTable();

          return {
            content: [{
              type: 'text',
              text: result.success ? 
                `Routing Table (via SSH):\n${result.stdout}` :
                `Failed to get routing table: ${result.stderr}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to get routing table via SSH: ${error.message}`
          );
        }
      },
    },
    {
      name: 'ssh_show_pf_rules',
      description: 'Show packet filter rules via SSH',
      inputSchema: {
        type: 'object',
        properties: {
          verbose: {
            type: 'boolean',
            description: 'Show verbose output',
            default: false
          }
        }
      },
      writes: 'none',
      requires: { ssh: true },
      handler: async ({ res, args }) => {
        try {
          const result = await res.ssh!.showPfRules({
            verbose: args?.verbose as boolean
          });

          return {
            content: [{
              type: 'text',
              text: result.success ? 
                `Packet Filter Rules:\n${result.stdout}` :
                `Failed to get PF rules: ${result.stderr}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to get PF rules via SSH: ${error.message}`
          );
        }
      },
    },
    {
      name: 'ssh_backup_config',
      description: 'Backup OPNsense configuration via SSH',
      inputSchema: {
        type: 'object',
        properties: {
          backupName: {
            type: 'string',
            description: 'Optional file name in /conf/backup, ending in .xml (letters, digits, ".", "_", "-")'
          }
        }
      },
      writes: 'firewall',
      level: 'admin',
      requires: { ssh: true },
      handler: async ({ res, args }) => {
        try {
          const result = await res.ssh!.backupConfig(
            args?.backupName as string
          );

          return {
            content: [{
              type: 'text',
              text: result.dryRun
                ? result.stdout
                : result.success
                  ? `✅ Configuration backed up successfully:\n${result.stdout}`
                  : `❌ Backup failed: ${result.stderr}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to backup config via SSH: ${error.message}`
          );
        }
      },
    },
    {
      name: 'ssh_restore_config',
      description: 'Restore OPNsense configuration via SSH',
      inputSchema: {
        type: 'object',
        properties: {
          backupPath: {
            type: 'string',
            description: 'Backup to restore: a .xml file directly in /conf/backup, as a file name or full path'
          }
        },
        required: ['backupPath']
      },
      writes: 'firewall',
      level: 'admin',
      requires: { ssh: true },
      handler: async ({ res, args }) => {
        if (!args || !args.backupPath) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'backupPath parameter is required'
          );
        }

        try {
          const result = await res.ssh!.restoreConfig(
            args.backupPath as string
          );

          return {
            content: [{
              type: 'text',
              text: result.success ? 
                `✅ Configuration restored successfully:\n${result.stdout}` :
                `❌ Restore failed: ${result.stderr}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to restore config via SSH: ${error.message}`
          );
        }
      },
    },
    {
      name: 'ssh_system_status',
      description: 'Get comprehensive system status via SSH',
      inputSchema: {
        type: 'object',
        properties: {}
      },
      writes: 'none',
      requires: { ssh: true },
      handler: async ({ res }) => {
        try {
          const result = await res.ssh!.getSystemStatus();

          return {
            content: [{
              type: 'text',
              text: result.success ? 
                `System Status:\n${result.stdout}` :
                `Failed to get system status: ${result.stderr}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to get system status via SSH: ${error.message}`
          );
        }
      },
    },
    {
      name: 'ssh_test_vlan_connectivity',
      description: 'Test connectivity between VLANs',
      inputSchema: {
        type: 'object',
        properties: {
          sourceInterface: {
            type: 'string',
            description: 'Source interface name (OS name, e.g. igb0 or vlan0.10)'
          },
          targetIP: {
            type: 'string',
            description: 'Target IPv4 address to test connectivity to'
          }
        },
        required: ['sourceInterface', 'targetIP']
      },
      writes: 'none',
      requires: { ssh: true },
      handler: async ({ res, args }) => {
        if (!args || !args.sourceInterface || !args.targetIP) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'sourceInterface and targetIP parameters are required'
          );
        }

        try {
          const result = await res.ssh!.testVLANConnectivity(
            args.sourceInterface as string,
            args.targetIP as string
          );

          return {
            content: [{
              type: 'text',
              text: result.success ? 
                `VLAN Connectivity Test:\n${result.stdout}` :
                `Connectivity test failed: ${result.stderr}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to test VLAN connectivity via SSH: ${error.message}`
          );
        }
      },
    },
    {
      name: 'ssh_batch_execute',
      description: 'Execute multiple commands in sequence via SSH',
      inputSchema: {
        type: 'object',
        properties: {
          commands: {
            type: 'array',
            items: { type: 'string' },
            description: 'Array of commands to execute'
          },
          stopOnError: {
            type: 'boolean',
            description: 'Stop execution if a command fails',
            default: false
          }
        },
        required: ['commands']
      },
      writes: 'ssh',
      level: 'admin',
      requires: { ssh: true },
      handler: async ({ res, args }) => {
        if (!args || !args.commands || !Array.isArray(args.commands)) {
          throw new McpError(
            ErrorCode.InvalidRequest,
            'commands array parameter is required'
          );
        }

        try {
          const result = await res.ssh!.executeBatch(
            args.commands as string[],
            {
              stopOnError: args.stopOnError as boolean
            }
          );

          const commands = args.commands as string[];
          const output = result.results.map((r, i) => 
            `Command ${i + 1}: ${commands[i]}\n` +
            `Status: ${r.success ? '✅ Success' : '❌ Failed'}\n` +
            `Exit Code: ${r.exitCode}\n` +
            `${r.stdout ? `Output:\n${r.stdout}\n` : ''}` +
            `${r.stderr ? `Error:\n${r.stderr}\n` : ''}`
          ).join('\n---\n');

          return {
            content: [{
              type: 'text',
              text: `Batch Execution ${result.success ? 'Completed' : 'Failed'}:\n\n${output}`
            }]
          };
        } catch (error: any) {
          throw new McpError(
            ErrorCode.InternalError,
            `Failed to execute batch commands via SSH: ${error.message}`
          );
        }
      },
    },
  ],
});
