// SPDX-License-Identifier: MIT
// Copyright (c) 2024 VinSpo and OPNSenseMCP contributors
// Copyright (c) 2026 Carl Johnson

// Tools: Shell commands over SSH (needs SSH credentials).
// Moved verbatim from src/index.ts (#29): definitions from ListTools, handlers
// from the CallTool switch, with `this` (the server) now `ctx`.
import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import type { ToolEntry } from './types.js';

export const sshTools: ToolEntry[] = [
  {
    definition: {
      name: 'ssh_execute',
      description: 'Execute arbitrary command via SSH on OPNsense (full CLI access)',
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
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      if (!args || !args.command) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'command parameter is required'
        );
      }

      try {
        const result = await ctx.sshExecutor!.execute(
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
    definition: {
      name: 'ssh_reload_firewall',
      description: 'Reload firewall rules via SSH',
      inputSchema: {
        type: 'object',
        properties: {}
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      try {
        // configctl filter reload regenerates the ruleset and loads it.
        // No separate `pfctl -f /tmp/rules.debug`: that could load a
        // stale file if the reload failed partway or ran asynchronously.
        const result = await ctx.sshExecutor!.execute('configctl filter reload');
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
    definition: {
      name: 'ssh_show_routing',
      description: 'Show routing table via SSH',
      inputSchema: {
        type: 'object',
        properties: {}
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      try {
        const result = await ctx.sshExecutor!.getRoutingTable();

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
    definition: {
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
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      try {
        const result = await ctx.sshExecutor!.showPfRules({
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
    definition: {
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
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      try {
        const result = await ctx.sshExecutor!.backupConfig(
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
    definition: {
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
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      if (!args || !args.backupPath) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'backupPath parameter is required'
        );
      }

      try {
        const result = await ctx.sshExecutor!.restoreConfig(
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
    definition: {
      name: 'ssh_system_status',
      description: 'Get comprehensive system status via SSH',
      inputSchema: {
        type: 'object',
        properties: {}
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      try {
        const result = await ctx.sshExecutor!.getSystemStatus();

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
    definition: {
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
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      if (!args || !args.sourceInterface || !args.targetIP) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'sourceInterface and targetIP parameters are required'
        );
      }

      try {
        const result = await ctx.sshExecutor!.testVLANConnectivity(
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
    definition: {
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
      }
    },
    handler: async (ctx, args) => {
      await ctx.ensureInitialized();

      if (!args || !args.commands || !Array.isArray(args.commands)) {
        throw new McpError(
          ErrorCode.InvalidRequest,
          'commands array parameter is required'
        );
      }

      try {
        const result = await ctx.sshExecutor!.executeBatch(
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
];
